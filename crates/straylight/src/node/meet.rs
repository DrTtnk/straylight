//! Meeting without Tor, only if both sides want it: who may, when, and what moves there.
//! The connection itself is in `direct.rs`.
use super::*;
use crate::direct::{Card, Door};

/// After a direct connection fails, how long before trying again: doubles each time.
const DIRECT_RETRY: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 60_000 });
const DIRECT_RETRY_MAX: Duration = Duration::from_secs(10 * 60);
/// One that lasted this long was a good one.
const DIRECT_GOOD: Duration = Duration::from_secs(120);

impl Node {
    /// Allows a direct connection, without Tor, with these devices and no others. It
    /// opens only if they allow it with us too, and each learns the other's IP address.
    /// Not remembered: after a restart everything goes through Tor again.
    pub fn allow_direct(&self, devices: &[String]) -> Result<()> {
        let r = self.roster();
        let mut ids = HashSet::new();
        for name in devices {
            let id = r.named(name)?.id;
            if id == self.0.me {
                return user("this is the device you are already on");
            }
            ids.insert(id);
        }
        *lock(&self.0.direct) = ids;
        for l in lock(&self.0.links).iter() {
            if l.direct && !self.may_go_direct(&l.peer) {
                l.close();
            }
        }
        Ok(())
    }

    pub(super) fn may_go_direct(&self, id: &DeviceId) -> bool {
        lock(&self.0.direct).contains(id) && self.roster().device(id).is_some()
    }
    pub(super) fn direct(&self, id: &DeviceId) -> Option<Arc<Link>> {
        self.live(id).filter(|l| l.direct)
    }
    /// Moves a stream to a direct link as soon as there is one, and again after each drop.
    /// Meanwhile it goes on over Tor.
    pub(super) async fn go_direct(
        &self,
        id: DeviceId,
        port: u16,
        name: StreamId,
        h: resume::Handle,
        mut on: Option<Arc<Link>>,
    ) {
        let mut news = self.0.arrived.subscribe();
        while self.may_go_direct(&id) {
            let Some(link) = self.direct(&id) else {
                self.try_direct(id);
                let _ = timeout(DIRECT_RETRY / 10, news.changed()).await;
                continue;
            };
            if on.as_ref().is_none_or(|l| !Arc::ptr_eq(l, &link)) {
                let q = Request::Open {
                    port,
                    id: name,
                    got: h.got(),
                    again: true,
                };
                if let Ok((s, Reply::Open(theirs))) = self.ask_on(&link, &q).await {
                    if h.attach(s, theirs).await.is_err() {
                        return;
                    }
                    // pieces entrusted to slow paths would hold up all the others
                    for l in self.extra(&id) {
                        l.close();
                    }
                }
                on = Some(link.clone());
            }
            link.closed.cancelled().await;
        }
    }
    /// Asks, over Tor, for a direct connection, unless it is too soon.
    fn try_direct(&self, id: DeviceId) {
        let line = lock(&self.0.asking).entry(id).or_default().clone();
        let Ok(busy) = line.try_lock_owned() else {
            return; // already at it
        };
        {
            let mut all = lock(&self.0.direct_tries);
            let (next, failures) = all.entry(id).or_insert((Instant::now(), 0));
            if *next > Instant::now() {
                return;
            }
            let wait = DIRECT_RETRY * 2u32.pow((*failures).min(10));
            *next = Instant::now() + wait.min(DIRECT_RETRY_MAX);
            *failures += 1;
        }
        let me = self.clone();
        self.spawn(async move {
            let r = me.ask_direct(&id).await;
            drop(busy);
            match r {
                Ok(l) => me.watch_direct(l).await,
                Err(e) => tracing::debug!("no direct connection: {e}"),
            }
        });
    }
    async fn ask_direct(&self, id: &DeviceId) -> Result<Arc<Link>> {
        let link = self.link_to(id).await?;
        if link.direct {
            return Ok(link);
        }
        let (mut s, reply) = self.ask_on(&link, &Request::Direct).await?;
        let Reply::Direct(theirs) = reply else {
            return Err(Error::Timeout("the other device does not allow it"));
        };
        // they agree, so now they may know where we are
        let door = self.door().await?;
        channel::send(&mut s, &door.card()).await?;
        let io = door.call(theirs).await?;
        let r = self.roster();
        let io = channel::dial(io, &r.network, &self.0.keys.device, id).await?;
        self.register(io, *id, true, Kind::Direct)
    }
    async fn door(&self) -> Result<Door> {
        Door::open(self.0.transport.outside().await.ok())
    }
    /// Somebody asks to meet us without Tor.
    pub(super) async fn meet(&self, link: &Link, mut s: Raw) -> Result<()> {
        let id = link.peer;
        // when both ask at the same moment, one of the two requests is enough
        let line = lock(&self.0.asking).entry(id).or_default().clone();
        let ours_goes_first = self.0.me < id && line.try_lock().is_err();
        let one = lock(&self.0.meeting).entry(id).or_default().clone();
        let one = one.try_lock_owned();
        if link.direct
            || !self.may_go_direct(&id)
            || self.direct(&id).is_some()
            || ours_goes_first
            || one.is_err()
            || !self.0.transport.status().0
        {
            let why = "no direct connection with this device".to_owned();
            return channel::send(&mut s, &Reply::Denied(why)).await;
        }
        let door = self.door().await?;
        channel::send(&mut s, &Reply::Direct(door.card())).await?;
        let theirs: Card = timeout(REPLY_TIME, channel::receive(&mut s))
            .await
            .map_err(|_| Error::Timeout("request"))??;
        let io = door.wait(theirs).await?;
        let network = self.roster().network.clone();
        let (io, _) = channel::answer(io, &network, &self.0.keys.device, |x| {
            *x == id && self.may_go_direct(x)
        })
        .await?;
        let l = self.register(io, id, false, Kind::Direct)?;
        drop((one, s)); // the link over Tor is free to rest
        self.watch_direct(l).await;
        Ok(())
    }
    /// Remembers whether a direct connection was a good one: if so, the next attempt
    /// need not wait.
    async fn watch_direct(&self, l: Arc<Link>) {
        tracing::info!("direct connection open");
        l.closed.cancelled().await;
        tracing::info!("direct connection closed, back to Tor");
        if l.since.elapsed() > DIRECT_GOOD {
            lock(&self.0.direct_tries).remove(&l.peer);
        }
    }
}
