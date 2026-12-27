//! Streams that outlive their link and can use several at once ("lanes").
//!
//! Every byte has a number and the sender keeps a copy until it is used: after a drop both sides
//! carry on from the last byte received. No cryptography here: links are already encrypted.
mod state;

use crate::error::{Error, Result};
use crate::link::Stream as Raw;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::sync::{CancellationToken, DropGuard, WaitForCancellationFutureOwned};

use state::{Lane, State};

/// Bytes on their way per direction, kept in memory.
const WINDOW: usize = 1 << 20;
/// The same with several lanes.
const WIDE_WINDOW: usize = 4 << 20;
const CHUNK: usize = 16 * 1024;
const ACK_EVERY: u64 = 64 * 1024;
const GOT_EVERY: u64 = 32 * 1024;
pub(crate) const RESUME_FOR: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 150 });
/// Including the first. Measured: more do not help.
pub(crate) const MAX_LANES: usize = 4;
/// An idle extra lane is given back after this long.
const LANE_IDLE: Duration = Duration::from_millis(if cfg!(test) { 700 } else { 60_000 });
/// A piece this late is sent again on a free lane; after twice as long on a third, and so on.
const LATE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2000 });
const TICK: Duration = Duration::from_millis(200);
/// At the end, how long slower lanes have to confirm.
const LAST_WORDS: Duration = Duration::from_secs(5);

const DATA: u8 = 1;
const ACK: u8 = 2;
/// Counts as one more byte, so that it gets confirmed too.
const END: u8 = 3;
/// Nobody reads on the other side any more.
const RESET: u8 = 4;
/// Bytes arrived on this lane. Only with several lanes.
const GOT: u8 = 5;

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// something to write
    work: watch::Sender<()>,
    /// room for more bytes from the program
    room: Notify,
    /// bytes for the program
    data: Notify,
}
impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn wake(&self) {
        self.work.send_replace(());
    }
}

enum Left {
    Finished,
    Reset,
    Broken,
}
/// `extra`: next to the links in use, not instead of the main one. `over` fires when let go.
struct NewLane {
    link: Raw,
    theirs: u64,
    extra: Option<CancellationToken>,
    /// we asked for it, so we give it back
    ours: bool,
}

#[derive(Clone)]
pub(crate) struct Handle {
    shared: Arc<Shared>,
    attach: mpsc::Sender<NewLane>,
    /// fires when the stream needs a link
    pub lost: Arc<Notify>,
    pub cut: CancellationToken,
}
impl Handle {
    pub fn got(&self) -> u64 {
        self.shared.lock().got
    }
    /// Both directions.
    pub fn moved(&self) -> u64 {
        let s = self.shared.lock();
        s.base + s.used
    }
    /// The other side may use several lanes...
    pub fn accept_wide(&self) {
        self.shared.lock().accepts_wide = true;
    }
    /// ...and so may we, once it has said it understands.
    pub fn go_wide(&self) {
        let mut s = self.shared.lock();
        (s.accepts_wide, s.wide) = (true, true);
        drop(s);
        self.shared.room.notify_one();
    }
    pub fn is_wide(&self) -> bool {
        self.shared.lock().wide
    }
    /// `theirs`: how much the other side has.
    pub async fn attach(&self, link: Raw, theirs: u64) -> Result<()> {
        self.add(link, theirs, None, false).await.map(drop)
    }
    /// The result fires when the stream lets go of the lane.
    pub async fn attach_extra(
        &self,
        link: Raw,
        theirs: u64,
        ours: bool,
    ) -> Result<CancellationToken> {
        let over = CancellationToken::new();
        self.add(link, theirs, Some(over.clone()), ours).await?;
        Ok(over)
    }
    async fn add(
        &self,
        link: Raw,
        theirs: u64,
        extra: Option<CancellationToken>,
        ours: bool,
    ) -> Result<()> {
        let new = NewLane {
            link,
            theirs,
            extra,
            ours,
        };
        self.attach.send(new).await.map_err(|_| Error::Closed)
    }
}

/// The program's end, the handle, and the work to spawn.
pub(crate) fn stream() -> (Stream, Handle, impl Future<Output = ()> + Send) {
    let (app, inner) = tokio::io::duplex(4 * CHUNK);
    let (tx, rx) = mpsc::channel(1);
    let (gone, failed) = (CancellationToken::new(), CancellationToken::new());
    let h = Handle {
        shared: Arc::default(),
        attach: tx,
        lost: Arc::default(),
        cut: CancellationToken::new(),
    };
    let s = Stream {
        io: app,
        failed: Box::pin(failed.clone().cancelled_owned()),
        has_failed: false,
        _gone: gone.clone().drop_guard(),
    };
    let work = run(
        inner,
        h.shared.clone(),
        rx,
        h.lost.clone(),
        h.cut.clone(),
        gone,
        failed.drop_guard(),
    );
    (s, h, work)
}

async fn run(
    inner: DuplexStream,
    shared: Arc<Shared>,
    links: mpsc::Receiver<NewLane>,
    lost: Arc<Notify>,
    cut: CancellationToken,
    gone: CancellationToken,
    failed: DropGuard,
) {
    let (r, w) = tokio::io::split(inner);
    let well = tokio::select! {
        biased;
        () = cut.cancelled() => false,
        well = carry(links, &shared, &lost, &gone) => well,
        () = from_program(r, &shared) => false,
        () = to_program(w, &shared) => false,
    };
    if well {
        failed.disarm();
    }
}
/// True if everything got through, both ways.
async fn carry(
    mut links: mpsc::Receiver<NewLane>,
    shared: &Shared,
    lost: &Notify,
    gone: &CancellationToken,
) -> bool {
    let mut lanes = FuturesUnordered::new();
    let mut main: Option<(u64, CancellationToken)> = None;
    let mut number = 0;
    let mut deadline = Instant::now() + RESUME_FOR;
    let mut over = false;
    loop {
        let (id, end) = tokio::select! {
            Some(new) = links.recv() => {
                if new.extra.is_some() && lanes.len() >= MAX_LANES {
                    new.extra.inspect(CancellationToken::cancel);
                    continue;
                }
                number += 1;
                let stop = CancellationToken::new();
                {
                    let mut st = shared.lock();
                    if !st.can_resume_from(new.theirs) {
                        tracing::warn!("stream closed: impossible resume point");
                        return false;
                    }
                    if new.extra.is_none()
                        && let Some((old, stop)) = main.replace((number, stop.clone()))
                    {
                        // first, or bytes would go out of order
                        st.lane_gone(old);
                        stop.cancel();
                    }
                    st.arrived_until(new.theirs);
                    st.lanes.insert(number, Lane::new());
                }
                lanes.push(travel(number, new, shared, gone, stop));
                continue;
            }
            Some(x) = lanes.next(), if !lanes.is_empty() => x,
            () = sleep_until(deadline), if lanes.is_empty() || over => return over,
        };
        let finished = {
            let mut st = shared.lock();
            st.lane_gone(id);
            st.finished()
        };
        shared.wake();
        match end {
            // they stopped after we had read everything: not a failure
            Ok(Left::Reset) => return shared.lock().read_all(),
            Ok(Left::Finished | Left::Broken) if finished => {
                if lanes.is_empty() {
                    return true;
                }
                if !over {
                    (over, deadline) = (true, Instant::now() + LAST_WORDS);
                }
            }
            Ok(_) if lanes.is_empty() => {
                deadline = Instant::now() + RESUME_FOR;
                lost.notify_one();
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("stream closed: {e}");
                return false;
            }
        }
    }
}
async fn from_program(mut r: ReadHalf<DuplexStream>, s: &Shared) {
    let mut b = vec![0; CHUNK];
    loop {
        let room = {
            let st = s.lock();
            let window = if st.wide { WIDE_WINDOW } else { WINDOW };
            window - st.out.len()
        };
        if room == 0 {
            s.room.notified().await;
            continue;
        }
        let n = r.read(&mut b[..room.min(CHUNK)]).await.unwrap_or(0);
        {
            let mut st = s.lock();
            st.out.extend(&b[..n]);
            st.out_ended = n == 0;
        }
        s.wake();
        if n == 0 {
            return std::future::pending().await;
        }
    }
}
async fn to_program(mut w: WriteHalf<DuplexStream>, s: &Shared) {
    // without a program, bytes are thrown away so that the rest can finish
    let mut listening = true;
    loop {
        let (b, end) = {
            let mut st = s.lock();
            let n = st.inbox.len().min(CHUNK);
            let b: Vec<u8> = st.inbox.drain(..n).collect();
            (b, st.in_ended && st.inbox.is_empty())
        };
        if !b.is_empty() {
            listening = listening && w.write_all(&b).await.is_ok();
            s.lock().used += b.len() as u64;
        }
        if end {
            let _ = w.shutdown().await;
            s.lock().used += 1;
            s.wake();
            return std::future::pending().await;
        }
        if b.is_empty() {
            s.data.notified().await;
        } else {
            s.wake();
        }
    }
}
async fn travel(
    id: u64,
    new: NewLane,
    s: &Shared,
    gone: &CancellationToken,
    stop: CancellationToken,
) -> (u64, Result<Left>) {
    let _over = new.extra.clone().map(CancellationToken::drop_guard);
    let returns = new.extra.is_some() && new.ours;
    let (r, w) = tokio::io::split(new.link);
    let end = tokio::select! {
        x = read_link(id, r, s) => x,
        x = write_link(id, w, s, gone, returns) => x,
        () = stop.cancelled() => Ok(Left::Broken),
    };
    (id, end)
}
async fn read_link(id: u64, mut r: ReadHalf<Raw>, s: &Shared) -> Result<Left> {
    let mut b = vec![0; CHUNK];
    loop {
        let head = async { Ok::<_, io::Error>((r.read_u8().await?, r.read_u64().await?)) };
        let Ok((what, at)) = head.await else {
            return Ok(Left::Broken);
        };
        let n = match what {
            DATA => {
                let Ok(n) = r.read_u16().await else {
                    return Ok(Left::Broken);
                };
                let n = usize::from(n);
                if n > CHUNK {
                    return Err(Error::Security("piece too large"));
                }
                if r.read_exact(&mut b[..n]).await.is_err() {
                    return Ok(Left::Broken);
                }
                s.lock().received(at, &b[..n])?;
                n as u64
            }
            END => {
                s.lock().ends_at(at)?;
                1
            }
            ACK => {
                s.lock().acked(at)?;
                s.room.notify_one();
                s.wake();
                continue;
            }
            GOT => {
                s.lock().got_on(id, at)?;
                s.wake();
                continue;
            }
            RESET => return Ok(Left::Reset),
            _ => return Err(Error::Security("unknown piece")),
        };
        s.data.notify_one();
        let mut st = s.lock();
        if let Some(l) = st.lanes.get_mut(&id) {
            l.arrived += n;
            l.last_used = Instant::now();
        }
        if st.wide {
            drop(st);
            s.wake(); // to tell how much has arrived
        }
    }
}
async fn write_link(
    id: u64,
    mut w: WriteHalf<Raw>,
    s: &Shared,
    gone: &CancellationToken,
    returns: bool,
) -> Result<Left> {
    let mut work = s.work.subscribe();
    let (mut confirmed, mut told, mut quiet) = (0, 0, false);
    let mut frame = Vec::with_capacity(CHUNK + 11);
    loop {
        let mut last = None;
        let mut soon = false;
        frame.clear();
        {
            let mut st = s.lock();
            let Some(l) = st.lanes.get(&id) else {
                return Ok(Left::Broken); // replaced
            };
            let (arrived, idle) = (l.arrived, l.last_used.elapsed());
            let untold = if st.wide { arrived - told } else { 0 };
            let mut say = |what: u8, at: u64| {
                frame.push(what);
                frame.extend(at.to_be_bytes());
            };
            if st.used >= confirmed + ACK_EVERY || (st.read_all() && st.used > confirmed) {
                confirmed = st.used;
                say(ACK, confirmed);
            } else if untold >= GOT_EVERY || (quiet && untold > 0) {
                told = arrived;
                say(GOT, told);
            } else if let Some((at, len)) = st.take(id) {
                if at == st.out_end() {
                    say(END, at);
                } else {
                    let from = (at - st.base) as usize;
                    say(DATA, at);
                    frame.extend((len as u16).to_be_bytes());
                    frame.extend(st.out.range(from..from + len as usize));
                }
            } else if st.finished() {
                last = Some(Left::Finished);
            } else if st.end_used && gone.is_cancelled() {
                say(RESET, 0);
                last = Some(Left::Reset);
            } else if returns && idle > LANE_IDLE && untold == 0 {
                last = Some(Left::Broken);
            }
            soon |= st.wide && (untold > 0 || !st.flying.is_empty());
        }
        quiet = false;
        if !frame.is_empty() {
            let sent = async {
                w.write_all(&frame).await?;
                w.flush().await
            };
            if sent.await.is_err() {
                return Ok(Left::Broken);
            }
        } else if last.is_none() {
            tokio::select! {
                r = work.changed() => if r.is_err() { return Ok(Left::Broken) },
                () = gone.cancelled(), if !gone.is_cancelled() => {}
                () = sleep(TICK), if soon => quiet = true,
                () = sleep(LANE_IDLE), if returns => {}
            }
        }
        if let Some(l) = last {
            let _ = w.shutdown().await;
            return Ok(l);
        }
    }
}

/// A stream to a service on another device. Survives drops; fails if the device is removed or the
/// service withdrawn.
pub struct Stream {
    io: DuplexStream,
    failed: Pin<Box<WaitForCancellationFutureOwned>>,
    has_failed: bool,
    _gone: DropGuard,
}
impl Stream {
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.has_failed || self.failed.as_mut().poll(cx).is_ready() {
            self.has_failed = true;
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed",
            ));
        }
        Ok(())
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        // a cut must never look like a normal end
        if buf.filled().len() == before && buf.remaining() > 0 {
            self.check(cx)?;
        }
        r
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
