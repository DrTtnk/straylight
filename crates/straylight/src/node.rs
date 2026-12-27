//! A running device: list, links, exposed services.
use crate::address::{Address, Mine, News, Signatures};
use crate::channel::{self, BoxIo, InviteChannel};
use crate::direct::{Card, Door};
use crate::error::{Error, Result, user};
use crate::invite::{self, Hello, Joined, Secret, Verdict};
use crate::keys::{DeviceId, DeviceKeys, OwnerKey, Seed, Signed, from_code, to_code};
use crate::link::{Link, Stream as Raw};
use crate::names::{self, Authority, Names};
use crate::resume::{self, MAX_LANES, RESUME_FOR, Stream};
use crate::roster::{Device, MAX_DEVICES, Mode, Roster, SignedRoster, check_name, now};
use crate::store::Store;
use crate::transport::{Fut, Listener, Transport};
use crate::{local, tor::Tor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::{CancellationToken, DropGuard};

const KEYS: &str = "keys.json";
const ROSTER: &str = "devices.json";
const SETTINGS: &str = "settings.json";
const MINE: &str = "address.json";
const BOOK: &str = "addresses.json";
const WEB: &str = "web-certificate.json";
/// Open while this lives, and what to wait for before the ports are free again.
type Doors = (DropGuard, Vec<tokio::task::JoinHandle<Option<()>>>);
/// How long a browser stays on an empty page before we say what is going on.
const PATIENCE: Duration = Duration::from_secs(4);

const DIAL_TIME: Duration = Duration::from_secs(75);
/// A call usually gets through in 3-10 s. After this long the path is probably lost
/// without anyone telling us: we also try another one, and the first to answer wins.
const NEXT_CALL: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 15_000 });
const MOST_CALLS: usize = 3;
/// When the network comes back, Tor may still refuse at once for a minute or two: it
/// waits before trying again the relays that did not answer. We ask again this often.
const ASK_TOR_AGAIN: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 3000 });
/// When joining, calling again soon beats hanging: some of the relays that keep the
/// addresses take minutes to answer, and a new call is likely to ask a different one.
const INVITE_DIAL_TIME: Duration = Duration::from_secs(45);
const NEXT_INVITE_CALL: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 8000 });
const INVITE_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 3000 });
const REPLY_TIME: Duration = Duration::from_secs(30);
/// After a restart we ask the others whether the list changed, at most for this long.
const GATE_TIME: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 90 });
/// seconds during which a list confirmed by the owner counts as just read
const JUST_CONFIRMED: u64 = if cfg!(test) { 0 } else { 120 };
const SYNC_EVERY: Duration = Duration::from_secs(30 * 60);
const RETRY_MIN: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 5000 });
/// Whoever comes back after everybody moved has to wait to be called:
/// this is the longest wait.
const RETRY_MAX: Duration = Duration::from_secs(5 * 60);
/// Gathers several new addresses into one round of updates.
const GATHER: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 1000 });
/// How often links are looked at. Those in use are also asked for a sign of life.
const LOOK_EVERY: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 5000 });
const PING_EVERY: Duration = Duration::from_secs(45);
/// After a ping, a link that stays completely silent for this long is dead. A slow
/// one is not: its bytes keep coming, even if the answer is stuck behind a big file.
const DEAD_AFTER: Duration = Duration::from_millis(if cfg!(test) { 1000 } else { 12_000 });
/// Whoever called pings at least every `PING_EVERY`: past this, they are gone.
const ABANDONED: Duration = Duration::from_secs(180);
/// Streams a single device can have open towards us.
const MAX_STREAMS: usize = 256;
const IDLE: Duration = Duration::from_secs(180);
/// A transfer is big once this much has gone through without a pause.
const BIG: u64 = 512 * 1024;
const LOOK_AT_TRANSFER: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 250 });
/// A transfer that has gone on for this long needs help even if it is not big yet:
/// it is on a slow path.
const SLOW: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 4000 });
/// The count starts again this often: a trickle that never ends is not a big transfer.
const COUNT_FOR: Duration = Duration::from_millis(if cfg!(test) { 1000 } else { 12_000 });
/// Extra paths we open towards a device in one hour. Every path shows a few more
/// relays that we exist: whoever sends us data must not be able to make us open many.
const EXTRA_PER_HOUR: usize = 24;
/// After extra paths could not be opened: doubles each time, so that a device that
/// is hard to reach does not use up the hour's worth in a few seconds.
const EXTRA_RETRY: Duration = Duration::from_millis(if cfg!(test) { 500 } else { 15_000 });
/// Streams with several lanes a single device can have towards us: they use more memory.
const MAX_WIDE: usize = 8;

/// After a direct connection fails, how long before trying again: doubles each time.
const DIRECT_RETRY: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 60_000 });
const DIRECT_RETRY_MAX: Duration = Duration::from_secs(10 * 60);
/// One that lasted this long was a good one.
const DIRECT_GOOD: Duration = Duration::from_secs(120);
/// Without Tor for this long, direct connections close too.
const DIRECT_WITHOUT_TOR: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

/// A service on another device, opened on 127.0.0.1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    pub device: String,
    pub port: u16,
    pub local: u16,
    /// the first part of its web address, chosen on this computer
    #[serde(default)]
    pub name: String,
}
impl Forward {
    /// The name it gets if nobody chooses one.
    fn usual_name(&self) -> String {
        let port = format!("-{}", self.port);
        let room = 32 - port.len();
        let device = &self.device[..self.device.len().min(room)];
        format!("{device}{port}")
    }
}
/// A service on this device, open to the others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    pub port: u16,
    /// the devices that may use it; `None`: every device in the network
    pub only: Option<Vec<String>>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub name: String,
    pub this: bool,
    pub owner: bool,
    pub connected: bool,
    /// connected without Tor in between, right now
    pub direct: bool,
}
/// The state to show to people.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub network: String,
    pub mode: String,
    /// the path in use: always Tor, unless a direct connection was allowed and is open
    pub path: String,
    /// the devices we allow a direct connection with
    pub direct_with: Vec<String>,
    pub tor_ready: bool,
    pub tor: String,
    pub list_version: u64,
    pub list_issued: u64,
    /// last time the owner confirmed the list
    pub list_confirmed: u64,
    pub devices: Vec<DeviceStatus>,
    pub exposed: Vec<Exposure>,
    pub forwards: Vec<Forward>,
    /// where their web pages answer by name, once [`Node::serve_names`] is on
    pub names: Option<Names>,
}
impl NetworkStatus {
    /// The web address of a service of another device. `plain`: the one that needs
    /// nothing from the system.
    pub fn address(&self, f: &Forward, plain: bool) -> Option<String> {
        let n = self.names.as_ref()?;
        Some(match &n.domain {
            Some(d) if !plain => format!("https://{}.{d}", f.name),
            _ => format!("http://{}.{}.localhost:{}", f.name, self.network, n.http),
        })
    }
}

/// Identities, not names: a new device reusing a name does not inherit permissions.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Service {
    port: u16,
    only: Option<Vec<DeviceId>>,
}
impl Service {
    fn allows(&self, id: &DeviceId) -> bool {
        self.only.as_ref().is_none_or(|o| o.contains(id))
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Settings {
    network: String,
    #[serde(default)]
    confirmed: u64,
    #[serde(default)]
    exposed: Vec<Service>,
    #[serde(default)]
    forwards: Vec<Forward>,
    #[serde(default)]
    names: Names,
}

#[derive(Serialize, Deserialize)]
enum Request {
    Sync(Box<News>),
    /// `again`: the stream already exists, `got` is how much of it has arrived.
    Open {
        port: u16,
        id: StreamId,
        got: u64,
        again: bool,
    },
    Ping,
    /// One more lane for a stream that exists. Version 0.3.0 does not know this one:
    /// it hangs up, and we stay on a single path.
    Lane {
        port: u16,
        id: StreamId,
        got: u64,
    },
    /// May we meet without Tor? Carries no address: those come only after a yes.
    Direct,
}
type StreamId = [u8; 16];
/// A stream towards another device, or from it to one of our services.
struct Session {
    handle: resume::Handle,
    /// the port, if the service is ours
    serves: Option<u16>,
}
#[derive(Serialize, Deserialize)]
enum Reply {
    Ok,
    News(Box<News>),
    Denied(String),
    /// how much of the stream has arrived
    Open(u64),
    /// yes, and this is where I am
    Direct(Card),
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Main,
    /// one more path for a big transfer
    Extra,
    /// not over Tor
    Direct,
}

/// who can discover the address, and the switch that turns it off
type Listening = (watch::Sender<Vec<crate::keys::Key>>, DropGuard);

struct Inner {
    store: Store,
    keys: DeviceKeys,
    me: DeviceId,
    transport: Arc<dyn Transport>,
    roster: watch::Sender<Arc<Roster>>,
    settings: Mutex<Settings>,
    links: Mutex<Vec<Arc<Link>>>,
    sessions: Mutex<HashMap<(DeviceId, StreamId), Session>>,
    /// fires when a link comes up, whichever side started it
    arrived: watch::Sender<()>,
    dialing: Mutex<HashMap<DeviceId, Arc<AsyncMutex<()>>>>,
    /// how many paths a big transfer may use, the first included
    paths: AtomicUsize,
    dialing_extra: Mutex<HashMap<DeviceId, Arc<AsyncMutex<()>>>>,
    /// when we opened extra paths, towards whom
    opened: Mutex<HashMap<DeviceId, Vec<Instant>>>,
    /// how many times in a row that failed
    extra_failures: Mutex<HashMap<DeviceId, u32>>,
    /// devices whose version only knows one path
    narrow: Mutex<HashSet<DeviceId>>,
    /// devices that may learn our IP address; only in memory, chosen at every start
    direct: Mutex<HashSet<DeviceId>>,
    /// when we may try again to meet a device directly, and how many times it failed
    direct_tries: Mutex<HashMap<DeviceId, (Instant, u32)>>,
    /// held while we ask a device to meet directly, and while one that asked us is awaited
    asking: Mutex<HashMap<DeviceId, Arc<AsyncMutex<()>>>>,
    meeting: Mutex<HashMap<DeviceId, Arc<AsyncMutex<()>>>>,
    /// known addresses, ours included
    book: Mutex<BTreeMap<DeviceId, Address>>,
    mine: Mutex<Mine>,
    /// grows with every piece of news to tell; next to it, the list version
    news: watch::Sender<(u64, (u64, u64))>,
    /// how far each device has caught up with the news
    acked: Mutex<HashMap<DeviceId, u64>>,
    /// which of our addresses each device knows
    knows_me: Mutex<HashMap<DeviceId, u64>>,
    /// true once the list has been rechecked after starting
    fresh: watch::Sender<bool>,
    /// one listener for each of our addresses that is still valid
    listeners: Mutex<HashMap<String, Listening>>,
    forwards: Mutex<HashMap<u16, DropGuard>>,
    /// the doors that answer by name, while they are open
    names: Mutex<Option<Doors>>,
    /// serialises changes to the list and to the addresses
    updating: AsyncMutex<()>,
    stop: CancellationToken,
}

/// A running device of the private network.
#[derive(Clone)]
pub struct Node(Arc<Inner>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
/// Asks for a sign of life. Any byte will do, the answer itself may be in a queue.
async fn still_alive(l: &Link) -> bool {
    let ping = async {
        let mut s = l.open().await?;
        channel::send(&mut s, &Request::Ping).await?;
        channel::receive::<_, Reply>(&mut s).await
    };
    let start = Instant::now();
    let silence = async {
        while l.silent_for().min(start.elapsed()) < DEAD_AFTER {
            sleep(DEAD_AFTER / 12).await;
        }
    };
    tokio::select! { r = ping => matches!(r, Ok(Reply::Ok)), () = silence => false }
}
fn describe(name: &str, k: &DeviceKeys) -> Device {
    Device {
        name: name.into(),
        id: k.device.x25519_public(),
        discovery: k.discovery.x25519_public(),
        sign: k.sign.sign_public(),
    }
}
/// Everything that lives on disk.
struct Saved {
    keys: DeviceKeys,
    roster: Roster,
    settings: Settings,
    mine: Mine,
    book: BTreeMap<DeviceId, Address>,
}
fn save_network(
    store: &Store,
    keys: &DeviceKeys,
    roster: &Roster,
    mine: &Mine,
    book: &Signatures,
) -> Result<()> {
    store.save(KEYS, keys)?;
    store.save(ROSTER, &roster.signed)?;
    store.save(MINE, mine)?;
    store.save(BOOK, book)?;
    // last on purpose: its presence means "this folder has a network"
    store.save(
        SETTINGS,
        &Settings {
            network: roster.network.clone(),
            confirmed: now(),
            ..Settings::default()
        },
    )
}
fn load_network(store: &Store) -> Result<Saved> {
    let Some(settings) = store.load::<Settings>(SETTINGS)? else {
        return user("there is no network here yet: use `stray create` or `stray join`");
    };
    let missing = || Error::User("some of the network's files are missing from this folder".into());
    let keys = store.load::<DeviceKeys>(KEYS)?.ok_or_else(missing)?;
    let roster = store.load::<SignedRoster>(ROSTER)?.ok_or_else(missing)?;
    let roster = roster.verify(Some(&settings.network))?;
    let mine = store.load::<Mine>(MINE)?.ok_or_else(missing)?;
    let mut book = BTreeMap::new();
    for (id, s) in store.load::<Signatures>(BOOK)?.unwrap_or_default() {
        if let Some(d) = roster.device(&id) {
            book.insert(id, Address::check(s, &d.sign)?);
        }
    }
    book.insert(keys.device.x25519_public(), mine.signed(&keys.sign)?);
    Ok(Saved {
        keys,
        roster,
        settings,
        mine,
        book,
    })
}
fn must_be_empty(store: &Store) -> Result<()> {
    match store.load::<Settings>(SETTINGS)? {
        Some(_) => {
            user("this device already belongs to a network: use a different folder for another one")
        }
        None => Ok(()),
    }
}

impl Node {
    /// Creates a network. Returns the recovery key, to be shown only once.
    /// With a `password`, every invite and removal will ask for it.
    pub fn create(
        dir: &Path,
        network: &str,
        device: &str,
        password: Option<&str>,
    ) -> Result<String> {
        check_name(network)?;
        check_name(device)?;
        let store = Store::open(dir)?;
        must_be_empty(&store)?;
        let (owner, recovery) = (Seed::generate(), Seed::generate());
        let keys = DeviceKeys {
            owner: Some(OwnerKey::new(&owner, password)?),
            ..DeviceKeys::generate()
        };
        let roster = Roster::create(network, describe(device, &keys), &owner, &recovery)?;
        let mine = Mine::new(roster.stamp());
        save_network(&store, &keys, &roster, &mine, &Signatures::new())?;
        Ok(to_code(recovery.bytes()).to_string())
    }

    /// Joins a network with an invite. `show` is told how it is going, and above all the
    /// check number: see [`Joining`]. If the line drops it calls again by itself.
    /// Returns the name of the network.
    pub async fn join(
        dir: &Path,
        code: &str,
        device: &str,
        show: impl FnMut(Joining<'_>) + Send,
    ) -> Result<String> {
        let secret = Secret::parse(code)?;
        check_name(device)?;
        let store = Store::open(dir)?;
        must_be_empty(&store)?;
        let tor = Tor::start(store.dir())?;
        Self::join_with(&store, tor, &secret, device, show).await
    }
    pub(crate) async fn join_with(
        store: &Store,
        net: Arc<dyn Transport>,
        secret: &Secret,
        device: &str,
        mut show: impl FnMut(Joining<'_>) + Send,
    ) -> Result<String> {
        let keys = DeviceKeys::generate();
        let me = describe(device, &keys);
        let mine = Mine::new((0, 0));
        let hello = Hello {
            name: me.name.clone(),
            discovery: me.discovery,
            sign: me.sign,
            address: mine.signed(&keys.sign)?.signed,
            patient: true,
        };
        let onion = secret.onion().onion();
        let mut limit = Instant::now() + invite::VALID_FOR;
        // does whoever invited us answer again after an interruption? Version 0.4 does not
        let mut patient = false;
        // who invited us, once we have started talking
        let mut owner = None;
        let (mut drawn, mut shown) = (invite::Drawn::default(), None);
        let (discovery, psk) = (secret.discovery(), secret.psk());
        let call = async || {
            let io = first_to_answer(|| net.connect_apart(&onion, &discovery)).await?;
            channel::invite(io, &keys.device, psk.bytes(), true).await
        };
        show(Joining::Looking);
        let done = loop {
            let attempt = async {
                let mut c = call().await?;
                match owner {
                    None => invite::guest(&mut c, hello.clone(), &mut drawn).await?,
                    Some(o) if o != c.peer => {
                        return Err(Error::Security("somebody else answers the invite"));
                    }
                    Some(_) => invite::guest_again(&mut c, hello.clone(), &mut drawn).await?,
                }
                Ok(c)
            };
            let r = match attempt.await {
                Ok(mut c) => {
                    owner = Some(c.peer);
                    limit = Instant::now() + invite::VALID_FOR;
                    if let Some(n) = &drawn.number
                        && shown != drawn.number
                    {
                        show(Joining::Number(n));
                        shown = drawn.number.clone();
                    } else {
                        show(Joining::Back);
                    }
                    let v = verdict(&mut c, &mut patient).await;
                    if v.is_err() {
                        // it was there a moment ago: if it does not come back soon, it is gone
                        limit = Instant::now() + invite::COME_BACK;
                        show(Joining::Interrupted);
                    }
                    v.map(|v| (v, c))
                }
                Err(e) => Err(e),
            };
            match r {
                Ok(x) => break x,
                Err(e @ Error::Security(_)) if owner.is_some() || drawn.tries > 0 => return Err(e),
                Err(e) if Instant::now() > limit => {
                    tracing::debug!("invite: {e}");
                    return user(if owner.is_some() {
                        "the invite was interrupted: ask for a new code"
                    } else {
                        "cannot reach whoever invited you: the code may have expired or been used already"
                    });
                }
                Err(e) => tracing::info!("invite, retrying: {e}"),
            }
            sleep(INVITE_PAUSE).await;
        };
        let (answer, mut c) = done;
        let r = match answer {
            Verdict::Welcome(n) => {
                let r = n.roster.verify(None)?;
                if r.device(&me.id) != Some(&me) || r.owner_device != c.peer {
                    return Err(Error::Security(
                        "the list received does not match the invite",
                    ));
                }
                let mut book = n.addresses;
                book.retain(|id, s| {
                    r.device(id)
                        .is_some_and(|d| Address::check(s.clone(), &d.sign).is_ok())
                });
                // this address was born just now: no removed device can know it
                save_network(store, &keys, &r, &mine.since(r.stamp()), &book)?;
                // we are in, whatever happens now: but the owner should know
                let tell = async {
                    while let Err(e) = invite::confirm(&mut c).await {
                        tracing::info!("invite, confirming again: {e}");
                        if !patient {
                            return;
                        }
                        show(Joining::Confirming);
                        c = loop {
                            match call().await {
                                Ok(mut n) if n.peer == c.peer => {
                                    let again = async {
                                        invite::guest_again(&mut n, hello.clone(), &mut drawn)
                                            .await?;
                                        verdict(&mut n, &mut true).await
                                    };
                                    if matches!(again.await, Ok(Verdict::Welcome(_))) {
                                        break n;
                                    }
                                }
                                _ => {}
                            }
                            sleep(INVITE_PAUSE).await;
                        };
                    }
                };
                let _ = timeout(invite::COME_BACK, tell).await;
                Ok(r.network_name)
            }
            Verdict::Refused(why) => {
                let _ = channel::send(&mut c.io, &Joined).await;
                user(format!("the owner did not accept: {}", why.escape_debug()))
            }
            Verdict::Wait => Err(Error::Closed),
        };
        net.forget(&onion);
        r
    }

    /// Makes this device the new owner, using the recovery key.
    /// Also the way out for a forgotten owner password.
    pub fn recover(dir: &Path, code: &str, password: Option<&str>) -> Result<()> {
        let recovery = Seed::from_bytes(*from_code::<32>(code)?);
        let store = Store::open(dir)?;
        let Saved {
            mut keys, roster, ..
        } = load_network(&store)?;
        let owner = Seed::generate();
        let next = roster.recover(&recovery, &owner, keys.device.x25519_public())?;
        keys.owner = Some(OwnerKey::new(&owner, password)?);
        store.save(KEYS, &keys)?;
        store.save(ROSTER, &next.signed)
    }
    /// Sets, changes or removes the owner password. The device must be stopped.
    pub fn set_password(dir: &Path, old: Option<&str>, new: Option<&str>) -> Result<()> {
        let store = Store::open(dir)?;
        let mut keys = load_network(&store)?.keys;
        let Some(owner) = &keys.owner else {
            return user("only the owner's device can do this");
        };
        keys.owner = Some(OwnerKey::new(&owner.open(old)?, new)?);
        store.save(KEYS, &keys)
    }

    /// Starts the device. Tor connects in the background.
    pub async fn start(dir: &Path) -> Result<Self> {
        let store = Store::open(dir)?;
        load_network(&store)?;
        let tor = Tor::start(store.dir())?;
        Self::start_with(store, tor).await
    }
    pub(crate) async fn start_with(store: Store, transport: Arc<dyn Transport>) -> Result<Self> {
        let Saved {
            keys,
            roster,
            mut settings,
            mine,
            book,
        } = load_network(&store)?;
        // connections made before 0.5 have no name
        for f in settings.forwards.iter_mut().filter(|f| f.name.is_empty()) {
            f.name = f.usual_name();
        }
        let me = keys.device.x25519_public();
        if roster.device(&me).is_none() {
            return user("this device is no longer registered in the network");
        }
        let saved = settings.forwards.clone();
        let node = Self(Arc::new(Inner {
            store,
            me,
            transport,
            // the owner decides the list and need not ask anyone. Whoever just
            // received it from the owner need not ask again.
            fresh: watch::Sender::new(
                roster.owner_device == me
                    || now() < settings.confirmed.saturating_add(JUST_CONFIRMED),
            ),
            keys,
            news: watch::Sender::new((1, roster.stamp())),
            book: Mutex::new(book),
            mine: Mutex::new(mine),
            knows_me: Mutex::default(),
            roster: watch::Sender::new(Arc::new(roster)),
            settings: Mutex::new(settings),
            links: Mutex::default(),
            sessions: Mutex::default(),
            arrived: watch::Sender::new(()),
            dialing: Mutex::default(),
            paths: AtomicUsize::new(MAX_LANES),
            dialing_extra: Mutex::default(),
            opened: Mutex::default(),
            extra_failures: Mutex::default(),
            narrow: Mutex::default(),
            direct: Mutex::default(),
            direct_tries: Mutex::default(),
            asking: Mutex::default(),
            meeting: Mutex::default(),
            acked: Mutex::default(),
            listeners: Mutex::default(),
            forwards: Mutex::default(),
            names: Mutex::default(),
            updating: AsyncMutex::default(),
            stop: CancellationToken::new(),
        }));
        // in case we stopped right in the middle of a removal
        node.renew_if_cut()?;
        node.refresh_listeners()?;
        node.spawn(node.clone().keep_in_sync());
        node.spawn(node.clone().keep_links());
        for f in saved {
            if let Err(e) = node.start_forward(&f).await {
                tracing::warn!("local port {}: {e}", f.local);
            }
        }
        Ok(node)
    }
    /// Shuts everything down. The folder can be reused afterwards.
    pub async fn shutdown(self) {
        self.0.stop.cancel();
        for l in lock(&self.0.links).drain(..) {
            l.close();
        }
        lock(&self.0.listeners).clear();
        lock(&self.0.forwards).clear();
        lock(&self.0.names).take();
        // background tasks let go of the folder as soon as they stop
        for _ in 0..100 {
            if Arc::strong_count(&self.0) == 1 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    }
    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(self.0.stop.clone().run_until_cancelled_owned(f));
    }
    fn roster(&self) -> Arc<Roster> {
        self.0.roster.borrow().clone()
    }

    // ---------- things a person asks for ----------

    /// How many Tor paths a big transfer may use at once, from 1 to 4 (the default).
    /// One is slower and shows a little less of this device to the network.
    pub fn set_paths(&self, n: usize) {
        self.0.paths.store(n.clamp(1, MAX_LANES), Relaxed);
    }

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

    pub fn status(&self) -> NetworkStatus {
        let (r, s) = (self.roster(), lock(&self.0.settings).clone());
        let (tor_ready, tor) = self.0.transport.status();
        let owner = r.owner_device == self.0.me;
        let is_direct = |id| self.direct(id).is_some();
        let mut direct_with = vec![];
        for d in &r.devices {
            if self.may_go_direct(&d.id) {
                direct_with.push(d.name.clone());
            }
        }
        NetworkStatus {
            network: r.network_name.clone(),
            mode: match r.mode {
                Mode::TorOnly if direct_with.is_empty() => "Tor only".into(),
                Mode::TorOnly => "Tor, direct allowed".into(),
            },
            path: if r.devices.iter().any(|d| is_direct(&d.id)) {
                "Tor and direct".into()
            } else {
                "Tor".into()
            },
            direct_with,
            tor_ready,
            tor,
            list_version: r.version,
            list_issued: r.issued,
            list_confirmed: if owner { now() } else { s.confirmed },
            devices: r
                .devices
                .iter()
                .map(|d| DeviceStatus {
                    name: d.name.clone(),
                    this: d.id == self.0.me,
                    owner: d.id == r.owner_device,
                    connected: self.live(&d.id).is_some(),
                    direct: is_direct(&d.id),
                })
                .collect(),
            exposed: s
                .exposed
                .iter()
                .map(|e| Exposure {
                    port: e.port,
                    only: e.only.as_ref().map(|o| {
                        o.iter()
                            .filter_map(|id| r.device(id).map(|d| d.name.clone()))
                            .collect()
                    }),
                })
                .collect(),
            forwards: s.forwards,
            names: lock(&self.0.names).is_some().then_some(s.names),
        }
    }
    /// Creates an invite: it works once and expires in ten minutes.
    /// If a password is needed and missing, returns [`Error::PasswordNeeded`].
    pub async fn invite(&self, password: Option<&str>) -> Result<Invitation> {
        let owner = self.owner_key(password).await?;
        if self.roster().devices.len() >= MAX_DEVICES {
            return user(format!(
                "the network already has {MAX_DEVICES} devices, the maximum"
            ));
        }
        let secret = Secret::generate();
        let label = format!("invite-{}", &secret.onion().onion()[..12]);
        let Listener {
            incoming,
            ready,
            stop,
            ..
        } = self.0.transport.listen(
            &label,
            &secret.onion(),
            vec![secret.discovery().x25519_public()],
        )?;
        Ok(Invitation {
            deadline: Instant::now() + invite::VALID_FOR,
            node: self.clone(),
            owner,
            callers: invite::answer(incoming, self.0.keys.device.clone(), secret.psk()),
            secret,
            ready,
            stop,
        })
    }
    /// Removes a device and closes its links at once.
    /// All the others change address: the ones it knew become useless.
    pub async fn remove(&self, name: &str, password: Option<&str>) -> Result<()> {
        let owner = self.owner_key(password).await?;
        let _guard = self.0.updating.lock().await;
        let r = self.roster();
        let d = r.named(name)?;
        if d.id == r.owner_device {
            return user("the owner's device cannot be removed");
        }
        let rest = r.devices.iter().filter(|x| x.id != d.id).cloned().collect();
        self.install(r.next(rest, &owner)?)
    }
    /// Makes a service on this computer reachable from every other device.
    pub fn expose(&self, port: u16) -> Result<()> {
        self.set_service(port, None)
    }
    /// Like [`Node::expose`], but only for the given devices. Replaces the
    /// previous choice for that port.
    pub fn expose_to(&self, port: u16, devices: &[String]) -> Result<()> {
        let r = self.roster();
        let mut only = vec![];
        for name in devices {
            let id = r.named(name)?.id;
            if id == self.0.me {
                return user("this is the device you are already on");
            }
            if !only.contains(&id) {
                only.push(id);
            }
        }
        if only.is_empty() {
            return user("name at least one device");
        }
        self.set_service(port, Some(only))
    }
    fn set_service(&self, port: u16, only: Option<Vec<DeviceId>>) -> Result<()> {
        if port == 0 {
            return user("port 0 is not valid");
        }
        let new = Service { port, only };
        self.settings(|s| {
            s.exposed.retain(|e| e.port != port);
            s.exposed.push(new.clone());
            s.exposed.sort_unstable_by_key(|e| e.port);
        })?;
        self.cut_forbidden();
        Ok(())
    }
    pub fn unexpose(&self, port: u16) -> Result<()> {
        if !lock(&self.0.settings)
            .exposed
            .iter()
            .any(|e| e.port == port)
        {
            return user(format!("port {port} was not exposed"));
        }
        self.settings(|s| s.exposed.retain(|e| e.port != port))?;
        self.cut_forbidden();
        Ok(())
    }
    fn allowed(&self, port: u16, id: &DeviceId) -> bool {
        self.roster().device(id).is_some()
            && lock(&self.0.settings)
                .exposed
                .iter()
                .any(|e| e.port == port && e.allows(id))
    }
    /// Links and streams that are already open must not outlive a revoked
    /// permission, not even streams that are waiting for a new link.
    fn cut_forbidden(&self) {
        let r = self.roster();
        for l in lock(&self.0.links).iter() {
            if r.device(&l.peer).is_none() {
                l.close();
            }
        }
        for ((id, _), s) in lock(&self.0.sessions).iter() {
            let fine = match s.serves {
                Some(port) => self.allowed(port, id),
                None => r.device(id).is_some(),
            };
            if !fine {
                s.handle.cut.cancel();
            }
        }
    }
    /// Opens another device's service on 127.0.0.1. Without `local` it tries the
    /// same port and, if that is taken, picks a free one.
    pub async fn connect(&self, device: &str, port: u16, local: Option<u16>) -> Result<Forward> {
        if self.roster().named(device)?.id == self.0.me {
            return user("this is the device you are already on");
        }
        if let Some(f) = lock(&self.0.settings)
            .forwards
            .iter()
            .find(|f| f.device == device && f.port == port && local.is_none_or(|l| l == f.local))
        {
            return Ok(f.clone());
        }
        let mut f = Forward {
            device: device.into(),
            port,
            local: local.unwrap_or(port),
            name: String::new(),
        };
        f.name = f.usual_name();
        if self.named(&f.name).is_some() {
            // two devices with long names that begin in the same way
            f.name = format!("service-{}", names::some_port());
        }
        f.local = match self.start_forward(&f).await {
            Ok(p) => p,
            Err(_) if local.is_none() => {
                self.start_forward(&Forward {
                    local: 0,
                    ..f.clone()
                })
                .await?
            }
            Err(e) => return user(format!("cannot use local port {}: {e}", f.local)),
        };
        self.settings(|s| s.forwards.push(f.clone()))?;
        Ok(f)
    }
    pub fn disconnect(&self, device: &str, port: u16) -> Result<()> {
        let mut found = false;
        self.settings(|s| {
            s.forwards.retain(|f| {
                let hit = f.device == device && f.port == port;
                if hit {
                    found = true;
                    lock(&self.0.forwards).remove(&f.local);
                }
                !hit
            })
        })?;
        if found {
            Ok(())
        } else {
            user(format!("there was no connection to {device}:{port}"))
        }
    }
    fn named(&self, name: &str) -> Option<Forward> {
        let s = lock(&self.0.settings);
        s.forwards.iter().find(|f| f.name == name).cloned()
    }
    /// Chooses the name of a service opened with [`Node::connect`], for its web address.
    /// It is only known here: the other device does not hear of it.
    pub fn name_service(&self, device: &str, port: u16, name: &str) -> Result<()> {
        check_name(name)?;
        let is_it = |f: &Forward| f.device == device && f.port == port;
        if self.named(name).is_some_and(|f| !is_it(&f)) {
            return user(format!("“{name}” is already the name of another service"));
        }
        let mut found = false;
        self.settings(|s| {
            for f in s.forwards.iter_mut().filter(|f| is_it(f)) {
                found = true;
                f.name = name.into();
            }
        })?;
        if found {
            Ok(())
        } else {
            user(format!("there is no connection to {device}:{port}"))
        }
    }

    // ---------- names ----------

    /// Opens the door that answers by name, on 127.0.0.1. Without a domain only names
    /// under `.localhost` work, over http; see [`Node::set_domain`].
    pub async fn serve_names(&self) -> Result<Names> {
        let mut n = lock(&self.0.settings).names.clone();
        let web = self.0.store.load::<Authority>(WEB)?;
        n.domain = web.as_ref().map(|a| a.domain().to_owned());
        // the old doors, if any, let go of their ports first
        let old = lock(&self.0.names).take();
        if let Some((guard, tasks)) = old {
            drop(guard);
            futures::future::join_all(tasks).await;
        }
        let stop = self.0.stop.child_token();
        let http = local::listen_near(&mut n.http, 7777).await?;
        let mut tasks = vec![self.doorman(http, None, &stop)];
        if let Some(a) = web {
            let https = local::listen_near(&mut n.https, 7443).await?;
            tasks.push(self.doorman(https, Some(a.acceptor()?), &stop));
            let dns = local::dns_near(&mut n.dns, 7753).await?;
            let domain = a.domain().to_owned();
            tasks.push(tokio::spawn(stop.clone().run_until_cancelled_owned(
                async move {
                    let mut b = [0; 512];
                    loop {
                        let Ok((len, from)) = dns.recv_from(&mut b).await else {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        if let Some(a) = names::dns_answer(&b[..len], &domain) {
                            let _ = dns.send_to(&a, from).await;
                        }
                    }
                },
            )));
        } else {
            (n.https, n.dns) = (0, 0);
        }
        self.settings(|s| s.names = n.clone())?;
        *lock(&self.0.names) = Some((stop.drop_guard(), tasks));
        Ok(n)
    }
    /// Chooses the domain for our names, for example `home.internal`, and makes a
    /// certificate for it. `None`: back to `.localhost` only, and the key is destroyed.
    /// Returns the certificate browsers have to trust, and what the administrator runs.
    pub async fn set_domain(&self, domain: Option<&str>) -> Result<Option<(String, String)>> {
        let made = match domain {
            None => {
                self.0.store.remove(WEB)?;
                None
            }
            Some(d) => {
                names::check_domain(d)?;
                let old = self.0.store.load::<Authority>(WEB)?;
                let a = match old.filter(|a| a.domain() == d) {
                    Some(a) => a,
                    None => Authority::new(d)?,
                };
                self.0.store.save(WEB, &a)?;
                Some(a.pem())
            }
        };
        let n = self.serve_names().await?;
        Ok(made.zip(names::setup_script(&n)))
    }
    /// Whether the system sends our domain here, without port numbers.
    pub async fn domain_works(&self) -> bool {
        let n = lock(&self.0.settings).names.clone();
        n.domain.is_some() && local::leads_here(names::HERE).await
    }
    fn doorman(
        &self,
        l: tokio::net::TcpListener,
        tls: Option<futures_rustls::TlsAcceptor>,
        stop: &CancellationToken,
    ) -> tokio::task::JoinHandle<Option<()>> {
        use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
        let (me, inner) = (self.clone(), stop.clone());
        tokio::spawn(stop.clone().run_until_cancelled_owned(async move {
            let slots = Arc::new(Semaphore::new(MAX_STREAMS));
            loop {
                let Ok(slot) = slots.clone().acquire_owned().await else {
                    return;
                };
                let tcp = local::visitor(&l).await;
                let (me, tls) = (me.clone(), tls.clone());
                tokio::spawn(inner.clone().run_until_cancelled_owned(async move {
                    let _slot = slot;
                    let r = match tls {
                        None => me.let_in(tcp, false).await,
                        Some(t) => match timeout(names::HEAD_TIME, t.accept(tcp.compat())).await {
                            Ok(Ok(s)) => me.let_in(s.compat(), true).await,
                            _ => return,
                        },
                    };
                    if let Err(e) = r {
                        tracing::debug!("by name: {e}");
                    }
                }));
            }
        }))
    }
    /// Reads the name in a request and leads it to the right service.
    async fn let_in(&self, mut s: impl AsyncRead + AsyncWrite + Unpin, safe: bool) -> Result<()> {
        let head = timeout(names::HEAD_TIME, names::read_head(&mut s)).await;
        let head = head.map_err(|_| Error::Timeout("request"))??;
        let (net, n) = (
            self.roster().network_name.clone(),
            lock(&self.0.settings).names.clone(),
        );
        let host = names::host(&head).unwrap_or_default();
        let plain = format!("{net}.localhost");
        let by_domain = n.domain.as_deref().and_then(|d| names::label(&host, d));
        // a site on the Internet may point its own name at this computer: only our names
        // are listened to, so it cannot use our visitors to reach the services
        let name = match (safe, by_domain, names::label(&host, &plain)) {
            (true, Some(l), _) | (false, None, Some(l)) => l,
            (false, Some(_), _) => {
                let to = format!("https://{host}{}", names::path(&head));
                return Ok(s.write_all(&names::redirect(&to)).await?);
            }
            _ => {
                let p = names::page(
                    "421 Misdirected Request",
                    "Not here",
                    "<p>This name does not belong to your private network.",
                );
                return Ok(s.write_all(&p).await?);
            }
        };
        if name.is_empty() {
            let base = match &n.domain {
                Some(d) if safe => format!(".{d}"),
                _ => format!(".{plain}:{}", n.http),
            };
            let scheme = if safe { "https" } else { "http" };
            let all = lock(&self.0.settings).forwards.clone();
            let list: String = all
                .iter()
                .map(|f| {
                    format!(
                        "<li><a href=\"{scheme}://{0}{base}\">{0}</a> ({1}, port {2})",
                        f.name, f.device, f.port
                    )
                })
                .collect();
            let body = if list.is_empty() {
                "<p>No service opened yet: use <code>stray connect NAME:PORT</code>.".into()
            } else {
                format!("<ul>{list}</ul>")
            };
            return Ok(s.write_all(&names::page("200 OK", &net, &body)).await?);
        }
        let Some(f) = self.named(name) else {
            let p = names::page(
                "404 Not Found",
                "No such service",
                "<p>No service of your devices has this name here. <code>stray list</code> shows them.",
            );
            return Ok(s.write_all(&p).await?);
        };
        let (me, d, port) = (self.clone(), f.device.clone(), f.port);
        // on its own, so that it goes on while the visitor sees the waiting page
        let stop = self.0.stop.clone();
        let mut there =
            tokio::spawn(stop.run_until_cancelled_owned(async move { me.open(&d, port).await }));
        let patience = if names::is_visit(&head) {
            PATIENCE
        } else {
            Duration::MAX
        };
        let Ok(there) = timeout(patience, &mut there).await else {
            return Ok(s.write_all(&names::wait_page(&f.device)).await?);
        };
        match there.ok().flatten().ok_or(Error::Closed)? {
            Ok(mut there) => {
                there.write_all(&head).await?;
                there.flush().await?;
                copy_bidirectional(&mut s, &mut there).await?;
            }
            Err(e) => {
                tracing::warn!("{}:{}: {e}", f.device, f.port);
                let body = format!(
                    "<p>{}.<p>Is <b>{}</b> on, with Straylight running and port {} open to this device?",
                    names::text(&e.to_string()),
                    f.device,
                    f.port
                );
                s.write_all(&names::page("502 Bad Gateway", "Cannot be reached", &body))
                    .await?;
            }
        }
        Ok(())
    }
    /// For programs: opens a stream to a service, without local ports.
    pub async fn open(&self, device: &str, port: u16) -> Result<Stream> {
        self.wait_fresh().await;
        let id = self.roster().named(device)?.id;
        let name = *crate::keys::random::<16>();
        let started_on = self.direct(&id);
        let (link, theirs) = match self.ask_stream(&id, port, name, None).await {
            // the link was already dead: once more, on a new one
            Err(Error::Closed | Error::Timeout(_) | Error::Io(_)) => {
                self.ask_stream(&id, port, name, None).await
            }
            r => r,
        }
        .map_err(|e| match e {
            Error::User(why) => Error::User(format!("{device}: {why}")),
            e => e,
        })?;
        let (stream, handle, work) = resume::stream();
        handle.attach(link, theirs).await?;
        self.keep_stream(id, name, None, handle.clone(), work);
        let me = self.clone();
        let over = handle.cut.clone();
        self.spawn(async move {
            let both = async {
                tokio::join!(
                    me.widen(id, port, name, handle.clone()),
                    me.reattach(id, port, name, handle.clone()),
                    me.go_direct(id, port, name, handle.clone(), started_on)
                )
            };
            let _ = over.run_until_cancelled(both).await;
        });
        Ok(stream)
    }
    /// Asks for a stream, new or (with `got`) one to carry on with.
    async fn ask_stream(
        &self,
        id: &DeviceId,
        port: u16,
        name: StreamId,
        got: Option<u64>,
    ) -> Result<(Raw, u64)> {
        let q = Request::Open {
            port,
            id: name,
            got: got.unwrap_or(0),
            again: got.is_some(),
        };
        match self.ask(id, &q).await? {
            (s, Reply::Open(theirs)) => Ok((s, theirs)),
            (_, Reply::Denied(why)) => user(why.escape_debug().to_string()),
            _ => Err(Error::Security("unexpected answer")),
        }
    }
    /// Runs a stream and forgets it when it ends. Whatever happens, `cut` is set.
    fn keep_stream(
        &self,
        peer: DeviceId,
        name: StreamId,
        serves: Option<u16>,
        handle: resume::Handle,
        work: impl Future<Output = ()> + Send + 'static,
    ) {
        let cut = handle.cut.clone();
        lock(&self.0.sessions).insert((peer, name), Session { handle, serves });
        // the permission may have been withdrawn just before we got on the list
        self.cut_forbidden();
        let me = self.clone();
        self.spawn(async move {
            work.await;
            cut.cancel();
            lock(&me.0.sessions).remove(&(peer, name));
        });
    }
    /// Finds a new link for a stream every time it loses the one it had.
    async fn reattach(&self, id: DeviceId, port: u16, name: StreamId, h: resume::Handle) {
        loop {
            h.lost.notified().await;
            let t = Instant::now();
            loop {
                match self.ask_stream(&id, port, name, Some(h.got())).await {
                    Ok((link, theirs)) => {
                        tracing::debug!("stream resumed after {:.1?}", t.elapsed());
                        if h.attach(link, theirs).await.is_err() {
                            return;
                        }
                        break;
                    }
                    Err(e @ (Error::User(_) | Error::Security(_))) => {
                        tracing::debug!("stream not resumed: {e}");
                        return h.cut.cancel();
                    }
                    Err(e) => tracing::debug!("stream not resumed yet: {e}"),
                }
                if t.elapsed() > RESUME_FOR {
                    return h.cut.cancel();
                }
                sleep(RETRY_MIN / 5).await;
            }
        }
    }

    /// Gives a stream more lanes while a lot is going through.
    async fn widen(&self, id: DeviceId, port: u16, name: StreamId, h: resume::Handle) {
        let mut lanes: Vec<(Arc<Link>, CancellationToken)> = vec![];
        let (mut start, mut since) = (h.moved(), Instant::now());
        loop {
            sleep(LOOK_AT_TRANSFER).await;
            let (moved, t) = (h.moved() - start, since.elapsed());
            if moved == 0 || t > COUNT_FOR {
                (start, since) = (start + moved, Instant::now());
            }
            let big = moved >= BIG || (moved >= BIG / 4 && t > SLOW);
            let want = self.0.paths.load(Relaxed) - 1;
            lanes.retain(|(_, over)| !over.is_cancelled());
            let other_ways = !lock(&self.0.narrow).contains(&id) && self.direct(&id).is_none();
            if !big || lanes.len() >= want || !other_ways {
                continue;
            }
            self.open_extra(&id, want);
            for link in self.extra(&id) {
                if lanes.len() >= want || lanes.iter().any(|(l, _)| Arc::ptr_eq(l, &link)) {
                    continue;
                }
                // they may answer on every lane before we hear that they agree
                h.accept_wide();
                let q = Request::Lane {
                    port,
                    id: name,
                    got: h.got(),
                };
                match self.ask_on(&link, &q).await {
                    Ok((s, Reply::Open(theirs))) => {
                        h.go_wide();
                        match h.attach_extra(s, theirs, true).await {
                            Ok(over) => lanes.push((link, over)),
                            Err(_) => return,
                        }
                    }
                    Ok(_) => return, // they would rather not
                    Err(e) => {
                        tracing::debug!("no extra lane: {e}");
                        if link.is_open() {
                            lock(&self.0.narrow).insert(id);
                            link.close();
                        }
                    }
                }
            }
        }
    }
    fn extra(&self, id: &DeviceId) -> Vec<Arc<Link>> {
        let mut links = lock(&self.0.links);
        links.retain(|l| l.is_open());
        let ours = |l: &&Arc<Link>| l.peer == *id && l.dialed && l.is_extra();
        links.iter().filter(ours).cloned().collect()
    }
    /// Opens the missing extra paths in the background, within the hourly limit.
    fn open_extra(&self, id: &DeviceId, want: usize) {
        let line = {
            let mut d = lock(&self.0.dialing_extra);
            d.entry(*id).or_default().clone()
        };
        let Ok(busy) = line.try_lock_owned() else {
            return; // already at it
        };
        let missing = {
            let mut opened = lock(&self.0.opened);
            let o = opened.entry(*id).or_default();
            o.retain(|t| t.elapsed() < Duration::from_secs(3600));
            let n = want
                .saturating_sub(self.extra(id).len())
                .min(EXTRA_PER_HOUR.saturating_sub(o.len()));
            o.extend(std::iter::repeat_n(Instant::now(), n));
            n
        };
        if missing == 0 {
            return;
        }
        let (me, id) = (self.clone(), *id);
        self.spawn(async move {
            let _busy = busy;
            let calls = (0..missing).map(|_| async {
                let t = Instant::now();
                let io = me.call(&id).await?;
                tracing::debug!("extra path ready in {:.1?}", t.elapsed());
                me.register(io, id, true, Kind::Extra)
            });
            let mut failed = 0;
            for r in futures::future::join_all(calls).await {
                if let Err(e) = r {
                    tracing::debug!("extra path: {e}");
                    failed += 1;
                }
            }
            let wait = {
                let mut all = lock(&me.0.extra_failures);
                if failed < missing {
                    all.remove(&id);
                    return;
                }
                let n = all.entry(id).or_insert(0u32);
                *n = (*n + 1).min(6);
                EXTRA_RETRY * 2u32.pow(*n - 1)
            };
            // nobody else tries in the meantime
            sleep(wait).await;
        });
    }

    // ---------- device list ----------

    /// The owner key, in memory only for the requested operation.
    async fn owner_key(&self, password: Option<&str>) -> Result<Seed> {
        match &self.0.keys.owner {
            Some(k) if self.roster().owner_device == self.0.me => {
                let k = k.clone();
                let p = password.map(|p| zeroize::Zeroizing::new(p.to_owned()));
                // opening the key keeps a CPU busy: not on this thread
                tokio::task::spawn_blocking(move || k.open(p.as_ref().map(|p| p.as_str())))
                    .await
                    .map_err(|_| Error::Closed)?
            }
            _ => user("only the owner's device can do this"),
        }
    }
    fn settings(&self, change: impl FnOnce(&mut Settings)) -> Result<()> {
        let mut s = lock(&self.0.settings);
        let mut new = s.clone();
        change(&mut new);
        self.0.store.save(SETTINGS, &new)?;
        *s = new;
        Ok(())
    }
    async fn add(&self, d: Device, address: Signed, owner: &Seed) -> Result<()> {
        let _guard = self.0.updating.lock().await;
        let r = self.roster();
        let mut all = r.devices.clone();
        let id = d.id;
        all.push(d);
        self.install(r.next(all, owner)?)?;
        self.learn([(id, address)].into())
    }
    /// What we know. Addresses first, then the list: that way nobody gets new
    /// addresses together with a list that still contains the removed device.
    fn news(&self) -> News {
        let addresses = lock(&self.0.book)
            .iter()
            .map(|(id, a)| (*id, a.signed.clone()))
            .collect();
        News {
            addresses,
            roster: self.roster().signed.clone(),
        }
    }
    /// News from another device: accepted only if signed and more recent.
    async fn offer(&self, from: &DeviceId, n: News) -> Result<()> {
        let _guard = self.0.updating.lock().await;
        let mine = self.roster();
        if n.roster != mine.signed {
            let r = n.roster.verify(Some(&mine.network))?;
            if r.stamp() > mine.stamp() {
                self.install(r)?;
            }
        }
        let known = lock(&self.0.book).get(&self.0.me).cloned();
        if let Some(a) = known
            && n.addresses.get(&self.0.me) == Some(&a.signed)
        {
            lock(&self.0.knows_me).insert(*from, a.seq);
        }
        self.learn(n.addresses)?;
        self.tidy_addresses()
    }
    /// Notes that there is something new to tell the others.
    fn changed(&self) {
        let stamp = self.roster().stamp();
        self.0.news.send_modify(|n| *n = (n.0 + 1, stamp));
    }

    // ---------- addresses ----------

    fn learn(&self, addresses: Signatures) -> Result<()> {
        let r = self.roster();
        let mut changed = false;
        for (id, s) in addresses {
            let Some(d) = r.device(&id) else { continue };
            let known = lock(&self.0.book).get(&id).cloned();
            if known.as_ref().is_some_and(|a| a.signed == s) {
                continue;
            }
            let Ok(a) = Address::check(s, &d.sign) else {
                tracing::warn!("invalid address for {}: ignored", d.name);
                continue;
            };
            if known.as_ref().is_some_and(|k| {
                // with equal numbers, only the address holder can decide
                k.seq > a.seq || (k.seq == a.seq && id != self.0.me)
            }) {
                continue;
            }
            changed = true;
            if id == self.0.me {
                // the others remember an address of ours that is gone here,
                // for instance after restoring an old backup
                let mine = lock(&self.0.mine).after(a.seq);
                self.set_mine(mine)?;
                continue;
            }
            lock(&self.0.book).insert(id, a);
            if let Some(k) = known {
                self.0.transport.forget(&k.onion);
            }
        }
        if changed {
            self.changed();
            self.save_book()?;
        }
        Ok(())
    }
    fn save_book(&self) -> Result<()> {
        self.0.store.save(BOOK, &self.news().addresses)
    }
    fn set_mine(&self, m: Mine) -> Result<()> {
        let a = m.signed(&self.0.keys.sign)?;
        // on disk before telling anyone: after a restart we must still answer there
        self.0.store.save(MINE, &m)?;
        *lock(&self.0.mine) = m;
        lock(&self.0.book).insert(self.0.me, a);
        self.refresh_listeners()
    }
    /// If somebody was removed since last time, we need an address they do not know.
    fn renew_if_cut(&self) -> Result<()> {
        let r = self.roster();
        let mine = lock(&self.0.mine).clone();
        if r.device(&self.0.me).is_some() && mine.is_older_than(r.cut) {
            self.set_mine(mine.renewed(r.stamp()))?;
            tracing::info!("address changed");
        }
        Ok(())
    }
    /// Turns off old addresses once nobody needs them.
    fn tidy_addresses(&self) -> Result<()> {
        let mine = lock(&self.0.mine).clone();
        let everyone = {
            let (r, k) = (self.roster(), lock(&self.0.knows_me));
            r.devices
                .iter()
                .all(|d| d.id == self.0.me || k.get(&d.id) == Some(&mine.seq))
        };
        match mine.tidy(everyone) {
            Some(m) => self.set_mine(m),
            None => Ok(()),
        }
    }
    /// Puts a list into force. Whoever is no longer on it loses their links at once.
    fn install(&self, r: Roster) -> Result<()> {
        // security first, disk second: a full disk must not save the removed device
        let r = Arc::new(r);
        self.0.roster.send_replace(r.clone());
        self.cut_forbidden();
        lock(&self.0.book).retain(|id, _| r.device(id).is_some());
        let result = self.after_install(&r);
        self.changed();
        tracing::info!("list version {}: {} devices", r.version, r.devices.len());
        result
    }
    fn after_install(&self, r: &Roster) -> Result<()> {
        self.refresh_listeners()?;
        self.0.store.save(ROSTER, &r.signed)?;
        self.settings(|s| {
            s.forwards.retain(|f| {
                let keep = r.named(&f.device).is_ok();
                if !keep {
                    lock(&self.0.forwards).remove(&f.local);
                }
                keep
            });
            // a service open only to the removed device closes: it does not open to all
            s.exposed.retain_mut(|e| {
                e.only.as_mut().is_none_or(|o| {
                    o.retain(|id| r.device(id).is_some());
                    !o.is_empty()
                })
            });
        })?;
        self.renew_if_cut()?;
        self.save_book()
    }
    /// Only the devices on the list can discover our addresses.
    fn refresh_listeners(&self) -> Result<()> {
        let r = self.roster();
        let allowed: Vec<_> = r
            .devices
            .iter()
            .filter(|d| d.id != self.0.me)
            .map(|d| d.discovery)
            .collect();
        let mine = lock(&self.0.mine).clone();
        let wanted: HashMap<String, &Seed> = if allowed.is_empty() || r.device(&self.0.me).is_none()
        {
            HashMap::new()
        } else {
            mine.listening().map(|s| (s.onion(), s)).collect()
        };
        let mut on = lock(&self.0.listeners);
        on.retain(|onion, _| wanted.contains_key(onion));
        for (onion, seed) in wanted {
            if let Some((tx, _)) = on.get(&onion) {
                tx.send_if_modified(|a| (*a != allowed).then(|| *a = allowed.clone()).is_some());
                continue;
            }
            // Tor wants a name for each address: one that does not reveal it in the logs
            let hash = data_encoding::HEXLOWER.encode(&Sha256::digest(&onion)[..6]);
            let l =
                self.0
                    .transport
                    .listen(&format!("straylight-{hash}"), seed, allowed.clone())?;
            on.insert(onion, (l.allowed, l.stop));
            self.spawn(self.clone().accept(l.incoming));
        }
        Ok(())
    }
    /// Passes the list and addresses to the others and asks for theirs. After each
    /// change it retries with whoever has not received it yet.
    async fn keep_in_sync(self) {
        let mut plan: HashMap<DeviceId, (Instant, Duration)> = HashMap::new();
        let gate = Instant::now() + GATE_TIME;
        let mut first_round = true;
        let mut news = self.0.news.subscribe();
        let mut told = news.borrow().1;
        loop {
            // a new list must be told at once, addresses can travel together
            if news.borrow().1 == told && news.borrow().0 > 1 {
                sleep(GATHER).await;
            }
            let (now_at, stamp) = *news.borrow_and_update();
            told = stamp;
            let r = self.roster();
            plan.retain(|id, _| r.device(id).is_some());
            let mut due = vec![];
            for d in r.devices.iter().filter(|d| d.id != self.0.me) {
                let p = plan.entry(d.id).or_insert((Instant::now(), RETRY_MIN));
                let known = lock(&self.0.acked).get(&d.id) == Some(&now_at);
                if !known && p.0 > Instant::now() + p.1 {
                    *p = (Instant::now(), RETRY_MIN); // news: tell them right away
                }
                if p.0 <= Instant::now() {
                    due.push(d.id);
                }
            }
            let slots = Arc::new(Semaphore::new(4));
            let round = futures::future::join_all(due.iter().map(|id| {
                let (me, slots) = (self.clone(), slots.clone());
                async move {
                    let _slot = slots.acquire().await;
                    let ok = me.sync_with(id).await;
                    if ok.is_ok() {
                        me.0.fresh.send_replace(true);
                    }
                    (*id, ok)
                }
            }));
            // a change during the round must not wait for devices that are off
            let round = tokio::select! {
                x = round => x,
                _ = news.wait_for(|n| n.1 != stamp) => { continue }
                () = tokio::time::sleep_until(gate), if first_round => { first_round = false; self.0.fresh.send_replace(true); continue }
            };
            first_round = false;
            self.0.fresh.send_replace(true);
            for (id, ok) in round {
                let p = plan.entry(id).or_insert((Instant::now(), RETRY_MIN));
                *p = match ok {
                    Ok(()) => (Instant::now() + SYNC_EVERY, RETRY_MIN),
                    Err(e) => {
                        tracing::debug!(?id, "list not exchanged: {e}");
                        (Instant::now() + p.1, (p.1 * 2).min(RETRY_MAX))
                    }
                };
            }
            if news.borrow().0 != now_at {
                continue; // news arrived during the round
            }
            let next = plan
                .values()
                .map(|p| p.0)
                .min()
                .unwrap_or_else(|| Instant::now() + SYNC_EVERY);
            tokio::select! { () = tokio::time::sleep_until(next) => {}, _ = news.changed() => {} }
        }
    }
    async fn sync_with(&self, id: &DeviceId) -> Result<()> {
        let (_, reply) = self.ask(id, &Request::Sync(Box::new(self.news()))).await?;
        let Reply::News(theirs) = reply else {
            return Err(Error::Security("unexpected answer"));
        };
        self.offer(id, (*theirs).clone()).await?;
        if *id == self.roster().owner_device {
            self.settings(|s| s.confirmed = now())?;
        }
        let at = self.0.news.borrow().0;
        if *theirs != self.news() {
            return Err(Error::Timeout("news still differ"));
        }
        lock(&self.0.acked).insert(*id, at);
        Ok(())
    }
    async fn wait_fresh(&self) {
        let _ = self.0.fresh.subscribe().wait_for(|f| *f).await;
    }

    // ---------- links ----------

    fn live(&self, id: &DeviceId) -> Option<Arc<Link>> {
        let mut links = lock(&self.0.links);
        links.retain(|l| l.is_open());
        // the latest one, but a direct one comes first
        let ours = links.iter().filter(|l| l.peer == *id && !l.is_extra());
        ours.max_by_key(|l| l.direct).cloned()
    }
    /// The link to a device. The first to come up wins: our call,
    /// or theirs if they called us in the meantime.
    async fn link_to(&self, id: &DeviceId) -> Result<Arc<Link>> {
        let mut news = self.0.arrived.subscribe();
        let theirs = async {
            loop {
                if let Some(l) = self.live(id) {
                    return l;
                }
                let _ = news.changed().await;
            }
        };
        tokio::select! { biased; l = theirs => Ok(l), r = self.dial(id) => r }
    }
    async fn dial(&self, id: &DeviceId) -> Result<Arc<Link>> {
        let one = lock(&self.0.dialing).entry(*id).or_default().clone();
        let _one = one.lock().await; // one call at a time per device
        if let Some(l) = self.live(id) {
            return Ok(l);
        }
        let io = self.call_until_answered(id).await?;
        self.register(io, *id, true, Kind::Main)
    }
    /// A new path to a device, with more attempts on other paths while nobody answers.
    /// If the trouble is our own Tor we keep asking. If it is the other device, which may
    /// well be off, we stop at once: whoever asked decides when to try again.
    async fn call_until_answered(&self, id: &DeviceId) -> Result<tokio::io::DuplexStream> {
        use futures::stream::{FuturesUnordered, StreamExt};
        let call = |wait| async move {
            sleep(wait).await;
            self.call(id).await
        };
        let mut calls = FuturesUnordered::from_iter([call(Duration::ZERO)]);
        let mut made = 1;
        let race = async {
            let mut next = tokio::time::interval_at(Instant::now() + NEXT_CALL, NEXT_CALL);
            loop {
                tokio::select! {
                    Some(r) = calls.next() => {
                        match r {
                            Err(e) if !calls.is_empty() => {
                                tracing::debug!(?id, "one call failed, another is under way: {e}");
                            }
                            Err(Error::NoTor(e)) => {
                                tracing::debug!(?id, "no way into Tor, asking again: {e}");
                                calls.push(call(ASK_TOR_AGAIN));
                            }
                            r => return r,
                        }
                    }
                    _ = next.tick(), if made < MOST_CALLS => {
                        made += 1;
                        tracing::debug!(?id, "no answer yet, call number {made}");
                        calls.push(call(Duration::ZERO));
                    }
                }
            }
        };
        timeout(DIAL_TIME, race)
            .await
            .map_err(|_| Error::Timeout("device cannot be reached"))?
    }
    /// A new path to a device.
    async fn call(&self, id: &DeviceId) -> Result<tokio::io::DuplexStream> {
        let r = self.roster();
        let d = r
            .device(id)
            .ok_or(Error::Security("device not registered"))?;
        let onion = lock(&self.0.book).get(&d.id).map(|a| a.onion.clone());
        let onion = onion.ok_or(Error::Timeout("address not known yet"))?;
        let dial = async {
            let io = self
                .0
                .transport
                .connect(&onion, &self.0.keys.discovery)
                .await?;
            channel::dial(io, &r.network, &self.0.keys.device, id).await
        };
        timeout(DIAL_TIME, dial)
            .await
            .map_err(|_| Error::Timeout("device cannot be reached"))?
    }
    fn register(
        &self,
        io: tokio::io::DuplexStream,
        id: DeviceId,
        dialed: bool,
        kind: Kind,
    ) -> Result<Arc<Link>> {
        let (extra, direct) = (kind == Kind::Extra, kind == Kind::Direct);
        let (link, inbound) = Link::new(io, id, dialed, extra, direct);
        lock(&self.0.links).push(link.clone());
        // check again after inserting: the list may have changed meanwhile
        let allowed = self.roster().device(&id).is_some() && (!direct || self.may_go_direct(&id));
        if !allowed || self.0.stop.is_cancelled() {
            link.close();
            return Err(Error::Security("device not registered"));
        }
        if kind == Kind::Main {
            // it may have restarted, and changed its mind
            lock(&self.0.direct_tries).remove(&id);
        }
        self.spawn(self.clone().serve_link(link.clone(), inbound));
        self.0.arrived.send_replace(());
        Ok(link)
    }
    async fn ask(&self, id: &DeviceId, q: &Request) -> Result<(Raw, Reply)> {
        let link = self.link_to(id).await?;
        self.ask_on(&link, q).await
    }
    async fn ask_on(&self, link: &Link, q: &Request) -> Result<(Raw, Reply)> {
        *lock(&link.last_used) = Instant::now();
        let talk = async {
            let mut s = link.open().await?;
            channel::send(&mut s, q).await?;
            let reply = channel::receive(&mut s).await?;
            Ok((s, reply))
        };
        // the other side may have to recheck the list first
        let limit = if matches!(q, Request::Open { .. }) {
            REPLY_TIME + GATE_TIME
        } else {
            REPLY_TIME
        };
        match timeout(limit, talk).await {
            Ok(r) => r,
            Err(_) => {
                link.close(); // silent: next time a new one is opened
                Err(Error::Timeout("device cannot be reached"))
            }
        }
    }
    async fn accept(self, mut incoming: mpsc::Receiver<BoxIo>) {
        let slots = Arc::new(Semaphore::new(32));
        while let Some(io) = incoming.recv().await {
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let me = self.clone();
            self.spawn(async move {
                let _slot = slot;
                let network = me.roster().network.clone();
                let r = channel::answer(io, &network, &me.0.keys.device, |id| {
                    me.roster().device(id).is_some()
                })
                .await;
                match r.and_then(|(io, id)| me.register(io, id, false, Kind::Main)) {
                    Ok(l) => tracing::debug!(peer = ?l.peer, "connected"),
                    Err(e) => tracing::info!("entry refused: {e}"),
                }
            });
        }
    }
    async fn serve_link(self, link: Arc<Link>, mut inbound: mpsc::Receiver<Raw>) {
        while let Some(s) = inbound.recv().await {
            let (me, link) = (self.clone(), link.clone());
            self.spawn(async move {
                if let Err(e) = me.serve_stream(&link, s).await {
                    tracing::debug!("stream: {e}");
                }
            });
        }
    }
    async fn serve_stream(&self, link: &Link, mut s: Raw) -> Result<()> {
        let q = timeout(REPLY_TIME, channel::receive(&mut s))
            .await
            .map_err(|_| Error::Timeout("request"))??;
        match q {
            Request::Ping => channel::send(&mut s, &Reply::Ok).await,
            Request::Direct => self.meet(link, s).await,
            Request::Sync(n) => {
                self.offer(&link.peer, *n).await?;
                channel::send(&mut s, &Reply::News(Box::new(self.news()))).await
            }
            Request::Open {
                port,
                id,
                got,
                again,
            } => {
                *lock(&link.last_used) = Instant::now();
                self.wait_fresh().await;
                let peer = link.peer;
                if self.roster().device(&peer).is_none() {
                    return Err(Error::Security("device not registered"));
                }
                // checked again every time a stream moves to a new link
                if !self.allowed(port, &peer) {
                    let why = format!("port {port} is not open to this device");
                    return channel::send(&mut s, &Reply::Denied(why)).await;
                }
                let known = {
                    let all = lock(&self.0.sessions);
                    all.get(&(peer, id))
                        .filter(|x| x.serves == Some(port))
                        .map(|x| x.handle.clone())
                };
                if let Some(h) = known {
                    channel::send(&mut s, &Reply::Open(h.got())).await?;
                    return h.attach(s, got).await;
                }
                let open = |n: &Self| {
                    let all = lock(&n.0.sessions);
                    all.keys().filter(|(p, _)| *p == peer).count()
                };
                if open(self) >= MAX_STREAMS {
                    return Err(Error::Security("too many streams"));
                }
                if again {
                    let why = "the connection was lost".to_owned();
                    return channel::send(&mut s, &Reply::Denied(why)).await;
                }
                let Ok(mut tcp) = local::connect(port).await else {
                    let why = format!("the service on port {port} is off");
                    return channel::send(&mut s, &Reply::Denied(why)).await;
                };
                let (mut stream, handle, work) = resume::stream();
                self.keep_stream(peer, id, Some(port), handle.clone(), work);
                channel::send(&mut s, &Reply::Open(0)).await?;
                handle.attach(s, got).await?;
                copy_bidirectional(&mut stream, &mut tcp).await?;
                Ok(())
            }
            Request::Lane { port, id, got } => {
                *lock(&link.last_used) = Instant::now();
                let peer = link.peer;
                let h = {
                    let all = lock(&self.0.sessions);
                    let wide = |k: &(DeviceId, StreamId), s: &Session| {
                        k.0 == peer && k.1 != id && s.handle.is_wide()
                    };
                    let many = all.iter().filter(|(k, s)| wide(k, s)).count() >= MAX_WIDE;
                    all.get(&(peer, id))
                        .filter(|x| x.serves == Some(port) && !many)
                        .map(|x| x.handle.clone())
                };
                let h = h.filter(|_| self.0.paths.load(Relaxed) > 1 && self.allowed(port, &peer));
                let Some(h) = h else {
                    let why = "no more lanes for this stream".to_owned();
                    return channel::send(&mut s, &Reply::Denied(why)).await;
                };
                if link.direct {
                    return Err(Error::Security("a direct link has one lane"));
                }
                link.extra.store(true, Relaxed);
                h.go_wide();
                channel::send(&mut s, &Reply::Open(h.got())).await?;
                h.attach_extra(s, got, false).await.map(drop)
            }
        }
    }

    // ---------- without Tor, only if both sides want it ----------

    fn may_go_direct(&self, id: &DeviceId) -> bool {
        lock(&self.0.direct).contains(id) && self.roster().device(id).is_some()
    }
    fn direct(&self, id: &DeviceId) -> Option<Arc<Link>> {
        self.live(id).filter(|l| l.direct)
    }
    /// Moves a stream to a direct link as soon as there is one, and again after each drop.
    /// Meanwhile it goes on over Tor.
    async fn go_direct(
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
    async fn meet(&self, link: &Link, mut s: Raw) -> Result<()> {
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
    /// Keeps useful links alive, lets go of the others.
    async fn keep_links(self) {
        // by link: a device can have several
        let mut pinged: HashMap<usize, Instant> = HashMap::new();
        let mut tor_seen = Instant::now();
        loop {
            sleep(LOOK_EVERY).await;
            if self.0.transport.status().0 {
                tor_seen = Instant::now();
            }
            let without_tor = tor_seen.elapsed() > DIRECT_WITHOUT_TOR;
            {
                let _guard = self.0.updating.lock().await;
                if let Err(e) = self.tidy_addresses() {
                    tracing::warn!("old addresses: {e}");
                }
            }
            let wanted: Vec<_> = {
                let (r, s) = (self.roster(), lock(&self.0.settings));
                s.forwards
                    .iter()
                    .filter_map(|f| r.named(&f.device).ok().map(|d| d.id))
                    .collect()
            };
            let links = lock(&self.0.links).clone();
            let key = |l: &Arc<Link>| Arc::as_ptr(l) as usize;
            pinged.retain(|k, _| links.iter().any(|l| key(l) == *k));
            for l in links.into_iter().filter(|l| l.is_open()) {
                let used = l.active() > 0;
                // silence after real traffic: is it a pause, or did the path die?
                let doubt = used && l.has_worked() && l.silent_for() > LOOK_EVERY;
                let idle = !used && lock(&l.last_used).elapsed() > IDLE;
                let due = pinged
                    .get(&key(&l))
                    .is_none_or(|t| t.elapsed() > PING_EVERY);
                let kept = !l.is_extra() && !l.direct && wanted.contains(&l.peer);
                if (l.dialed && idle && !kept)
                    || (l.direct && without_tor)
                    || (!l.dialed && l.silent_for() > ABANDONED)
                {
                    l.close();
                } else if (doubt || ((used || l.dialed) && due)) && l.start_ping() {
                    pinged.insert(key(&l), Instant::now());
                    self.spawn(async move {
                        if !still_alive(&l).await {
                            tracing::debug!(peer = ?l.peer, "link dead");
                            l.close();
                        }
                        l.end_ping();
                    });
                }
            }
        }
    }
    async fn start_forward(&self, f: &Forward) -> Result<u16> {
        let listener = local::listen(f.local).await?;
        let port = listener.local_addr()?.port();
        let stop = self.0.stop.child_token();
        lock(&self.0.forwards).insert(port, stop.clone().drop_guard());
        let (me, f, inner) = (self.clone(), f.clone(), stop.clone());
        tokio::spawn(stop.run_until_cancelled_owned(async move {
            me.spawn_warm(&f, &inner);
            loop {
                let mut tcp = local::visitor(&listener).await;
                let (me, f) = (me.clone(), f.clone());
                tokio::spawn(inner.clone().run_until_cancelled_owned(async move {
                    match me.open(&f.device, f.port).await {
                        Ok(mut s) => drop(copy_bidirectional(&mut tcp, &mut s).await),
                        Err(e) => tracing::warn!("{}:{}: {e}", f.device, f.port),
                    }
                }));
            }
        }));
        Ok(port)
    }
    /// Prepares the link before it is needed and rebuilds it if it drops.
    fn spawn_warm(&self, f: &Forward, stop: &CancellationToken) {
        let (me, name) = (self.clone(), f.device.clone());
        tokio::spawn(stop.clone().run_until_cancelled_owned(async move {
            let mut wait = RETRY_MIN;
            loop {
                let Ok(id) = me.roster().named(&name).map(|d| d.id) else {
                    return;
                };
                match me.link_to(&id).await {
                    Ok(l) => {
                        wait = RETRY_MIN;
                        l.closed.cancelled().await;
                        sleep(Duration::from_secs(1)).await;
                    }
                    Err(_) => {
                        sleep(wait).await;
                        wait = (wait * 2).min(Duration::from_secs(300));
                    }
                }
            }
        }));
    }
}

/// What happens while joining, for whoever is waiting in front of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Joining<'a> {
    /// Looking for the device that made the invite: usually seconds, sometimes minutes.
    Looking,
    /// Must match the one shown on the other screen. After an interruption there may be a
    /// new one: only the last counts.
    Number(&'a str),
    /// The line dropped: calling again.
    Interrupted,
    /// Found again, and the number is still the same.
    Back,
    /// We are in, but the line dropped: calling again so that the owner knows. It can be
    /// interrupted without harm.
    Confirming,
}
/// Calls, and calls again if there is no answer; the first that gets through wins. The
/// others are dropped before saying a word, so the owner does not take them for a try.
async fn first_to_answer<'a>(call: impl Fn() -> Fut<'a, BoxIo>) -> Result<BoxIo> {
    use futures::stream::{FuturesUnordered, StreamExt};
    let race = async {
        let mut calls = FuturesUnordered::from_iter([call()]);
        let mut next =
            tokio::time::interval_at(Instant::now() + NEXT_INVITE_CALL, NEXT_INVITE_CALL);
        loop {
            tokio::select! {
                Some(r) = calls.next() => match r {
                    Err(e) if !calls.is_empty() => tracing::debug!("invite, one call failed: {e}"),
                    r => return r,
                },
                _ = next.tick(), if calls.len() < MOST_CALLS => {
                    tracing::debug!("invite: no answer yet, calling again");
                    calls.push(call());
                }
            }
        }
    };
    let r = timeout(INVITE_DIAL_TIME, race).await;
    r.map_err(|_| Error::Timeout("invite"))?
}
/// Waits for the owner's decision.
async fn verdict(c: &mut InviteChannel, patient: &mut bool) -> Result<Verdict> {
    // version 0.4 says nothing until the owner decides
    let mut patience = invite::VALID_FOR;
    loop {
        match timeout(patience, channel::receive(&mut c.io)).await {
            Ok(Ok(Verdict::Wait)) => (patience, *patient) = (invite::SILENCE, true),
            Ok(v) => return v,
            Err(_) => return Err(Error::Timeout("no answer from the owner")),
        }
    }
}

/// An invite waiting for the new device.
pub struct Invitation {
    node: Node,
    owner: Seed,
    secret: Secret,
    callers: invite::Callers,
    ready: watch::Receiver<bool>,
    stop: DropGuard,
    deadline: Instant,
}
impl Invitation {
    /// The code to give to the new device. It is a secret.
    pub fn code(&self) -> String {
        self.secret.code().to_string()
    }
    /// Ends when Tor says that anybody with the code can find us. It often says so late:
    /// the code can be given out and used before.
    pub fn ready(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut ready = self.ready.clone();
        async move {
            if ready.wait_for(|r| *r).await.is_err() {
                std::future::pending().await
            }
        }
    }
    /// Waits for the new device, even if the line drops while the two are talking.
    /// The invite is spent whatever happens.
    pub async fn wait(mut self) -> Result<Candidate> {
        let found = invite::meet(&mut self.callers);
        let (channel, number, h) = match tokio::time::timeout_at(self.deadline, found).await {
            Ok(c) => c?,
            Err(_) => return user("the invite expired before anyone used it"),
        };
        let device = Device {
            name: h.name,
            id: channel.peer,
            discovery: h.discovery,
            sign: h.sign,
        };
        let (say, verdict) = oneshot::channel();
        let (heard, told) = oneshot::channel();
        tokio::spawn(invite::attend(
            channel,
            self.callers,
            h.patient,
            verdict,
            heard,
            self.stop,
        ));
        let c = Candidate {
            node: self.node,
            owner: self.owner,
            address: h.address,
            device,
            number,
            say,
            told,
        };
        // obvious problems: tell both sides right away
        let r = c.node.roster();
        let problem = if check_name(&c.device.name).is_err() {
            Some("the device name cannot be used")
        } else if r.named(&c.device.name).is_ok() {
            Some("there is already a device with this name")
        } else if Address::check(c.address.clone(), &c.device.sign).is_err() {
            Some("the device address is not valid")
        } else {
            None
        };
        if let Some(p) = problem {
            c.tell(Verdict::Refused(p.into())).await;
            return user(format!("{p}: create a new invite"));
        }
        Ok(c)
    }
}

/// A device asking to come in: it needs the owner's confirmation.
pub struct Candidate {
    node: Node,
    owner: Seed,
    device: Device,
    address: Signed,
    number: String,
    say: oneshot::Sender<Verdict>,
    /// did it get the answer?
    told: oneshot::Receiver<bool>,
}
impl Candidate {
    pub fn name(&self) -> &str {
        &self.device.name
    }
    /// Must match the one shown on the other screen.
    pub fn number(&self) -> &str {
        &self.number
    }
    async fn tell(self, v: Verdict) -> bool {
        self.say.send(v).is_ok() && self.told.await.unwrap_or(false)
    }
    /// If the line drops, waits up to three minutes for the device to come back.
    pub async fn accept(self) -> Result<()> {
        let (d, a) = (self.device.clone(), self.address.clone());
        if let Err(e) = self.node.add(d, a, &self.owner).await {
            // for instance, somebody with the same name came in meanwhile
            if self.node.roster().device(&self.device.id).is_none() {
                let why = "this device could not be added to the list";
                self.tell(Verdict::Refused(why.into())).await;
            }
            return Err(e);
        }
        let welcome = Verdict::Welcome(Box::new(self.node.news()));
        let name = self.device.name.clone();
        if self.tell(welcome).await {
            return Ok(());
        }
        user(format!(
            "“{name}” is registered but did not confirm: if it does not connect, remove it and invite it again"
        ))
    }
    pub async fn refuse(self) {
        self.tell(Verdict::Refused(
            "the numbers differ, or the owner did not recognise you".into(),
        ))
        .await;
    }
}

#[cfg(test)]
#[path = "node_tests.rs"]
mod tests;
