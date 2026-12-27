//! Invites: a 16-byte secret from which everything needed is derived.
//!
//! The check number shown on both screens uses the well-known "commit, then
//! reveal" scheme (as in ZRTP and Bluetooth pairing): someone in the middle would
//! have a one in a million chance, without being able to try many
//! combinations.
//!
//! The line may drop halfway. The new device then calls again with the same key: if the
//! owner had already seen its number, they carry on from there; otherwise they start
//! over, with a new number. Starting over is what someone who stole the code would do,
//! hoping for two equal numbers: hence [`MAX_TRIES`].
use crate::address::News;
use crate::channel::{self, BoxIo, InviteChannel};
use crate::error::{Error, Result};
use crate::keys::{Key, Seed, Signed, from_code, random, to_code};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tokio_util::sync::DropGuard;
use zeroize::Zeroizing;

pub(crate) const VALID_FOR: Duration = Duration::from_secs(600);
const STEP: Duration = Duration::from_secs(60);
/// How many times each of the two sides draws a number with one code.
pub(crate) const MAX_TRIES: usize = 3;
/// While somebody looks at the numbers, the owner's device says this often that it is there.
const BEAT: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });
/// Without hearing it for this long, the new device calls again.
pub(crate) const SILENCE: Duration = Duration::from_millis(if cfg!(test) { 1000 } else { 35_000 });
/// How long one of the two waits for the other to come back.
pub(crate) const COME_BACK: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 180 });
/// The last word may be lost: the owner stays reachable a little longer to repeat it.
const LINGER: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });
const ANSWER: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });

pub(crate) struct Secret(Zeroizing<[u8; 16]>);
impl Secret {
    pub fn generate() -> Self {
        Self(random())
    }
    pub fn code(&self) -> Zeroizing<String> {
        to_code(&*self.0)
    }
    pub fn parse(code: &str) -> Result<Self> {
        Ok(Self(from_code(code)?))
    }
    fn derive(&self, label: &str) -> Seed {
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(b"straylight/1/invite"), &*self.0)
            .expand(label.as_bytes(), out.as_mut())
            .expect("32 bytes are always valid");
        Seed::from_bytes(*out)
    }
    pub fn onion(&self) -> Seed {
        self.derive("onion")
    }
    pub fn discovery(&self) -> Seed {
        self.derive("discovery")
    }
    pub fn psk(&self) -> Seed {
        self.derive("psk")
    }
}

/// What the new device says about itself.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Hello {
    pub name: String,
    pub discovery: Key,
    pub sign: Key,
    pub address: Signed,
    /// It understands [`Verdict::Wait`]. Version 0.4 does not.
    #[serde(default)]
    pub patient: bool,
}
#[derive(Serialize, Deserialize)]
enum Step {
    Commit(Key),
    Nonce(Key),
    Reveal(Key, Hello),
    /// From the new device: the line dropped, do you still have me? The answer is the
    /// same word, or [`Step::Restart`].
    Again,
    Restart,
}
#[derive(Serialize, Deserialize)]
pub(crate) enum Verdict {
    Welcome(Box<News>),
    Refused(String),
    /// The owner has not decided yet.
    Wait,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Joined;

fn commitment(nonce: &Key) -> Key {
    Key(Sha256::digest([b"straylight/1/commitment\0", &nonce.0[..]].concat()).into())
}
fn check_number(c: &InviteChannel, guest: &Key, owner: &Key) -> String {
    let h = Sha256::digest([b"straylight/1/number\0", &c.hash[..], &guest.0, &owner.0].concat());
    let n = u64::from_be_bytes(h[..8].try_into().expect("8 bytes")) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}
async fn step(c: &mut InviteChannel) -> Result<Step> {
    timeout(STEP, channel::receive(&mut c.io))
        .await
        .map_err(|_| Error::Timeout("invite interrupted"))?
}
const BAD: Error = Error::Security("invalid invite");

/// The numbers drawn by the new device.
#[derive(Default)]
pub(crate) struct Drawn {
    /// the last one, known before the owner can see its own: if the line drops right then
    /// we still have it
    pub number: Option<String>,
    pub tries: usize,
}
/// The new device's side.
pub(crate) async fn guest(c: &mut InviteChannel, me: Hello, drawn: &mut Drawn) -> Result<()> {
    if drawn.tries == MAX_TRIES {
        return Err(Error::Security("the invite was interrupted too many times"));
    }
    let mine = Key(*random());
    channel::send(&mut c.io, &Step::Commit(commitment(&mine))).await?;
    let Step::Nonce(theirs) = step(c).await? else {
        return Err(BAD);
    };
    drawn.tries += 1;
    drawn.number = Some(check_number(c, &mine, &theirs));
    channel::send(&mut c.io, &Step::Reveal(mine, me)).await
}
/// The same after the line dropped: from where we were, or from the start.
pub(crate) async fn guest_again(c: &mut InviteChannel, me: Hello, drawn: &mut Drawn) -> Result<()> {
    channel::send(&mut c.io, &Step::Again).await?;
    match step(c).await? {
        Step::Again if drawn.number.is_some() => Ok(()),
        Step::Restart => guest(c, me, drawn).await,
        _ => Err(BAD),
    }
}
/// The owner's side. Counts in `tries` the numbers drawn.
async fn owner(c: &mut InviteChannel, tries: &mut usize) -> Result<(String, Hello)> {
    let promise = match step(c).await? {
        Step::Commit(p) => p,
        Step::Again => {
            channel::send(&mut c.io, &Step::Restart).await?;
            let Step::Commit(p) = step(c).await? else {
                return Err(BAD);
            };
            p
        }
        _ => return Err(BAD),
    };
    if *tries == MAX_TRIES {
        return Err(BAD);
    }
    // from here on the other side can work out the number
    *tries += 1;
    let mine = Key(*random());
    channel::send(&mut c.io, &Step::Nonce(mine)).await?;
    let Step::Reveal(theirs, hello) = step(c).await? else {
        return Err(BAD);
    };
    if commitment(&theirs) != promise {
        return Err(BAD);
    }
    Ok((check_number(c, &theirs, &mine), hello))
}

/// Whoever calls the invite's address and knows the code.
pub(crate) type Callers = mpsc::Receiver<InviteChannel>;
/// Keeps answering while the owner is busy with somebody: a caller may be the same device,
/// coming back on a new line.
pub(crate) fn answer(mut incoming: mpsc::Receiver<BoxIo>, me: Seed, psk: Seed) -> Callers {
    let (tx, callers) = mpsc::channel(4);
    tokio::spawn(async move {
        while let Some(io) = incoming.recv().await {
            let (tx, me, psk) = (tx.clone(), me.clone(), psk.clone());
            tokio::spawn(async move {
                match channel::invite(io, &me, psk.bytes(), false).await {
                    Ok(c) => drop(tx.send(c).await),
                    Err(e) => tracing::info!("invite, invalid attempt: {e}"),
                }
            });
        }
    });
    callers
}
/// Waits until somebody has shown a number. The last to call wins: if the line dropped,
/// the previous call may stay silent without ever closing.
pub(crate) async fn meet(callers: &mut Callers) -> Result<(InviteChannel, String, Hello)> {
    let (mut tries, mut next) = (0, None);
    loop {
        let mut c = match next.take() {
            Some(c) => c,
            None => callers.recv().await.ok_or(Error::Closed)?,
        };
        let r = tokio::select! {
            r = owner(&mut c, &mut tries) => r,
            Some(n) = callers.recv() => { next = Some(n); continue }
        };
        match r {
            Ok((number, hello)) => return Ok((c, number, hello)),
            Err(e) => tracing::info!("invite, attempt {tries} interrupted: {e}"),
        }
        if tries == MAX_TRIES {
            return crate::error::user(
                "the invite was interrupted too many times: create a new one",
            );
        }
    }
}
/// The same device, on a new line. Never ends if nobody can call any more.
async fn back(callers: &mut Callers, peer: &Key) -> InviteChannel {
    let mut c = call_from(callers, peer).await;
    loop {
        let again = async {
            let hello = timeout(ANSWER, channel::receive(&mut c.io)).await;
            matches!(hello, Ok(Ok(Step::Again)))
                && channel::send(&mut c.io, &Step::Again).await.is_ok()
        };
        // the last to call wins, as in `meet`
        let next = tokio::select! {
            true = again => None,
            n = call_from(callers, peer) => Some(n),
        };
        let Some(n) = next else {
            tracing::info!("invite: the new device is back after an interruption");
            return c;
        };
        c = n;
    }
}
async fn call_from(callers: &mut Callers, peer: &Key) -> InviteChannel {
    while let Some(c) = callers.recv().await {
        if c.peer == *peer {
            return c;
        }
    }
    std::future::pending().await
}
async fn deliver(c: &mut InviteChannel, v: &Verdict, patient: bool) -> Result<()> {
    channel::send(&mut c.io, v).await?;
    // a line that seems dead may still deliver everything, late: whoever knows how to
    // call again does so by itself, meanwhile we keep listening here
    let welcome = matches!(v, Verdict::Welcome(_));
    let limit = if patient && welcome {
        COME_BACK
    } else {
        ANSWER
    };
    let heard = timeout(limit, channel::receive::<_, Joined>(&mut c.io));
    heard.await.map_err(|_| Error::Timeout("invite"))??;
    if welcome {
        channel::send(&mut c.io, &Joined).await?;
    }
    Ok(())
}
/// The new device is in, and says so. An error means the owner may not have heard.
pub(crate) async fn confirm(c: &mut InviteChannel) -> Result<()> {
    channel::send(&mut c.io, &Joined).await?;
    let heard = timeout(ANSWER / 2, channel::receive::<_, Joined>(&mut c.io));
    heard.await.map_err(|_| Error::Timeout("invite"))?.map(drop)
}
/// Keeps company to the new device until the owner decides, then tells it. If the line
/// drops, before or after, waits for it to come back. `told` hears whether it got the
/// answer. The address goes down with `stop`.
pub(crate) async fn attend(
    mut c: InviteChannel,
    mut callers: Callers,
    patient: bool,
    mut verdict: oneshot::Receiver<Verdict>,
    told: oneshot::Sender<bool>,
    stop: DropGuard,
) {
    let peer = c.peer;
    let v = 'decided: loop {
        // goes on from one beat to the next: coming back can take longer than that
        let mut returned = std::pin::pin!(back(&mut callers, &peer));
        c = loop {
            if patient && let Err(e) = channel::send(&mut c.io, &Verdict::Wait).await {
                tracing::debug!("invite: {e}");
            }
            tokio::select! {
                v = &mut verdict => match v {
                    Ok(v) => break 'decided v,
                    Err(_) => return,
                },
                n = &mut returned => break n,
                () = sleep(BEAT) => {}
            }
        };
    };
    let tell = async {
        loop {
            let r = tokio::select! {
                r = deliver(&mut c, &v, patient) => r,
                n = back(&mut callers, &peer) => { c = n; continue }
            };
            match r {
                Ok(()) => return true,
                // nobody waits for a refused device
                Err(_) if !patient || matches!(v, Verdict::Refused(_)) => return false,
                Err(e) => tracing::info!("invite: no confirmation, waiting for a new call: {e}"),
            }
            c = back(&mut callers, &peer).await;
        }
    };
    let heard = timeout(COME_BACK, tell).await.unwrap_or(false);
    let linger = heard && patient && matches!(v, Verdict::Welcome(_));
    let stop = linger.then_some(stop);
    let _ = told.send(heard);
    if stop.is_some() {
        let repeat = async {
            loop {
                let mut c = back(&mut callers, &peer).await;
                let _ = deliver(&mut c, &v, patient).await;
            }
        };
        let _: Result<(), _> = timeout(LINGER, repeat).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pair() -> (InviteChannel, InviteChannel) {
        let (x, y) = tokio::io::duplex(4096);
        let (a, b) = (Seed::generate(), Seed::generate());
        let (g, o) = tokio::join!(
            channel::invite(Box::new(x), &a, &[1; 32], true),
            channel::invite(Box::new(y), &b, &[1; 32], false)
        );
        (g.unwrap(), o.unwrap())
    }
    fn hello() -> Hello {
        Hello {
            name: "b".into(),
            discovery: Key([0; 32]),
            sign: Key([0; 32]),
            address: Signed::new(&Seed::generate(), "test", String::new()),
            patient: true,
        }
    }
    #[tokio::test]
    async fn same_number_on_both_screens() {
        let (mut g, mut o) = pair().await;
        let (mut n, mut t) = (Drawn::default(), 0);
        let (a, b) = tokio::join!(guest(&mut g, hello(), &mut n), owner(&mut o, &mut t));
        a.unwrap();
        assert_eq!((n.number.unwrap(), t), (b.unwrap().0, 1));
    }
    #[tokio::test]
    async fn someone_in_the_middle_shows_different_numbers() {
        // whoever steals the code opens two channels and relays the same messages
        let ((mut g, mut m1), (mut m2, mut o)) = (pair().await, pair().await);
        let relay = async {
            tokio::io::copy_bidirectional(&mut m1.io, &mut m2.io)
                .await
                .ok()
        };
        let (mut n, mut t) = (Drawn::default(), 0);
        let both = async { tokio::join!(guest(&mut g, hello(), &mut n), owner(&mut o, &mut t)) };
        let (a, b) = tokio::select! { r = both => r, _ = relay => unreachable!() };
        a.unwrap();
        assert_ne!(n.number.unwrap(), b.unwrap().0);
    }
    #[tokio::test]
    async fn changing_the_revealed_value_is_caught() {
        let (mut g, mut o) = pair().await;
        let cheat = async {
            channel::send(&mut g.io, &Step::Commit(commitment(&Key([1; 32]))))
                .await
                .unwrap();
            step(&mut g).await.unwrap();
            channel::send(&mut g.io, &Step::Reveal(Key([2; 32]), hello()))
                .await
                .unwrap();
        };
        let mut t = 0;
        assert!(tokio::join!(cheat, owner(&mut o, &mut t)).1.is_err());
    }
    #[tokio::test]
    async fn a_line_dropped_halfway_does_not_spend_the_invite() {
        let (tx, mut callers) = mpsc::channel(4);
        let (me, them) = (Seed::generate(), Seed::generate());
        let call = async || {
            let (x, y) = tokio::io::duplex(4096);
            let (g, o) = tokio::join!(
                channel::invite(Box::new(x), &me, &[1; 32], true),
                channel::invite(Box::new(y), &them, &[1; 32], false)
            );
            tx.send(o.unwrap()).await.unwrap();
            g.unwrap()
        };
        let guest = async {
            // it hangs up as soon as it has the owner's part
            let (mut g, mut n) = (call().await, Drawn::default());
            let first = Step::Commit(commitment(&Key([1; 32])));
            channel::send(&mut g.io, &first).await.unwrap();
            step(&mut g).await.unwrap();
            drop(g);
            let mut g = call().await;
            guest_again(&mut g, hello(), &mut n).await.unwrap();
            (g, n.number.unwrap())
        };
        let ((_g, n), o) = tokio::join!(guest, meet(&mut callers));
        assert_eq!(n, o.unwrap().1);
    }
    /// Whoever stole the code sees the number before revealing its own part: it could hang
    /// up and call again until the number suits it.
    #[tokio::test]
    async fn numbers_cannot_be_drawn_forever() {
        let (tx, mut callers) = mpsc::channel(4);
        let thief = async {
            for n in 1.. {
                let (mut g, o) = pair().await;
                if tx.send(o).await.is_err() {
                    return n;
                }
                let first = Step::Commit(commitment(&Key([1; 32])));
                let _ = channel::send(&mut g.io, &first).await;
                if step(&mut g).await.is_err() {
                    return n - 1;
                }
            }
            0
        };
        let owner = async {
            let r = meet(&mut callers).await;
            drop(callers);
            r.err().unwrap().to_string()
        };
        let (drawn, e) = tokio::join!(thief, owner);
        assert!(e.contains("too many times"), "{e}");
        assert_eq!(drawn - 1, MAX_TRIES);
    }
    #[tokio::test]
    async fn the_last_word_is_repeated() {
        let (tx, mut callers) = mpsc::channel(4);
        let (me, them) = (Seed::generate(), Seed::generate());
        let call = async || {
            let (x, y) = tokio::io::duplex(4096);
            let (g, o) = tokio::join!(
                channel::invite(Box::new(x), &me, &[1; 32], true),
                channel::invite(Box::new(y), &them, &[1; 32], false)
            );
            tx.send(o.unwrap()).await.unwrap();
            g.unwrap()
        };
        let mut drawn = Drawn::default();
        let mut g = call().await;
        let (r, o) = tokio::join!(guest(&mut g, hello(), &mut drawn), meet(&mut callers));
        r.unwrap();
        let ((say, verdict), (heard, told)) = (oneshot::channel(), oneshot::channel());
        let address = tokio_util::sync::CancellationToken::new();
        let stop = address.clone().drop_guard();
        tokio::spawn(attend(o.unwrap().0, callers, true, verdict, heard, stop));
        let (owner, k) = (Seed::generate(), Key([0; 32]));
        let first = crate::roster::Device {
            name: "pc".into(),
            id: k,
            discovery: k,
            sign: k,
        };
        let roster = crate::roster::Roster::create("home", first, &owner, &Seed::generate());
        let news = News {
            roster: roster.unwrap().signed.clone(),
            addresses: Default::default(),
        };
        assert!(say.send(Verdict::Welcome(Box::new(news))).is_ok());
        let welcome = async |g: &mut InviteChannel| {
            while !matches!(
                channel::receive(&mut g.io).await.unwrap(),
                Verdict::Welcome(_)
            ) {}
        };
        welcome(&mut g).await;
        channel::send(&mut g.io, &Joined).await.unwrap();
        assert!(told.await.unwrap());
        // it goes away without having heard the thanks, and calls again
        drop(g);
        let mut g = call().await;
        guest_again(&mut g, hello(), &mut drawn).await.unwrap();
        welcome(&mut g).await;
        confirm(&mut g).await.unwrap();
        // then the address goes down
        timeout(LINGER * 2, address.cancelled()).await.unwrap();
    }
    /// Over a slow path, saying "do you still have me?" takes longer than a beat.
    #[tokio::test]
    async fn coming_back_slowly_is_still_coming_back() {
        let (tx, mut callers) = mpsc::channel(4);
        let (me, them) = (Seed::generate(), Seed::generate());
        let call = async || {
            let (x, y) = tokio::io::duplex(4096);
            let (g, o) = tokio::join!(
                channel::invite(Box::new(x), &me, &[1; 32], true),
                channel::invite(Box::new(y), &them, &[1; 32], false)
            );
            tx.send(o.unwrap()).await.unwrap();
            g.unwrap()
        };
        let mut drawn = Drawn::default();
        let mut g = call().await;
        let (r, o) = tokio::join!(guest(&mut g, hello(), &mut drawn), meet(&mut callers));
        r.unwrap();
        let ((_say, verdict), (heard, _told)) = (oneshot::channel(), oneshot::channel());
        let stop = tokio_util::sync::CancellationToken::new().drop_guard();
        tokio::spawn(attend(o.unwrap().0, callers, true, verdict, heard, stop));
        // one that stays silent does not hold up the next one either
        let _silent = call().await;
        let mut g = call().await;
        sleep(BEAT * 3).await;
        let again = guest_again(&mut g, hello(), &mut drawn);
        timeout(ANSWER / 2, again).await.unwrap().unwrap();
        assert_eq!(drawn.tries, 1);
    }
    /// The same from the other side: a false owner asks the new device to start over.
    #[tokio::test]
    async fn the_new_device_does_not_draw_forever_either() {
        let mut drawn = Drawn::default();
        for n in 0..=MAX_TRIES {
            let (mut g, mut o) = pair().await;
            let thief = async {
                step(&mut o).await.unwrap();
                channel::send(&mut o.io, &Step::Restart).await.unwrap();
                if step(&mut o).await.is_ok() {
                    let nonce = Step::Nonce(Key([n as u8; 32]));
                    channel::send(&mut o.io, &nonce).await.unwrap();
                }
            };
            let guest = async {
                let r = guest_again(&mut g, hello(), &mut drawn).await;
                drop(g);
                r
            };
            let (r, ()) = tokio::join!(guest, thief);
            assert_eq!(r.is_ok(), n < MAX_TRIES);
        }
    }
    /// Version 0.4 has no word for it: it must not be sent any `Wait`.
    #[test]
    fn older_devices_are_recognised() {
        let mut old = serde_json::to_value(hello()).unwrap();
        old.as_object_mut().unwrap().remove("patient");
        assert!(!serde_json::from_value::<Hello>(old).unwrap().patient);
    }
    #[test]
    fn code_gives_the_same_keys() {
        let s = Secret::generate();
        let t = Secret::parse(&s.code()).unwrap();
        assert_eq!(s.onion().onion(), t.onion().onion());
        assert_ne!(s.discovery().bytes(), s.psk().bytes());
    }
}
