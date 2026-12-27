//! Whole networks on a fake in-memory Internet: same code, without Tor.
use super::*;
use crate::invite::{self, Secret};
use crate::transport::fake::{FakeNet, Hub};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Pc {
    dir: TempDir,
    net: Arc<FakeNet>,
    node: Node,
}
impl Pc {
    async fn restart(&mut self) {
        self.node.clone().shutdown().await;
        // two copies of the node: ours still holds the folder
        let placeholder = tmp();
        Node::create(placeholder.path(), "x", "x", None).unwrap();
        self.node = Node::start_with(Store::open(placeholder.path()).unwrap(), self.net.clone())
            .await
            .unwrap();
        self.node = Node::start_with(open(self.dir.path()).await, self.net.clone())
            .await
            .unwrap();
    }
}
async fn open(p: &Path) -> Store {
    for _ in 0..100 {
        if let Ok(s) = Store::open(p) {
            return s;
        }
        sleep(Duration::from_millis(20)).await;
    }
    Store::open(p).unwrap()
}
async fn owner(hub: &Hub) -> (Pc, String) {
    let (dir, net) = (tmp(), FakeNet::new(hub));
    let rec = Node::create(dir.path(), "home", "pc", None).unwrap();
    let node = Node::start_with(open(dir.path()).await, net.clone())
        .await
        .unwrap();
    (Pc { dir, net, node }, rec)
}
async fn join(hub: &Hub, owner: &Node, name: &str) -> Pc {
    let (dir, net) = (tmp(), FakeNet::new(hub));
    let inv = owner.invite(None).await.unwrap();
    let secret = Secret::parse(&inv.code()).unwrap();
    let store = open(dir.path()).await;
    let mut seen = String::new();
    let (c, g) = tokio::join!(
        async {
            let c = inv.wait().await.unwrap();
            assert_eq!(c.name(), name);
            let n = c.number().to_owned();
            c.accept().await.unwrap();
            n
        },
        Node::join_with(&store, net.clone(), &secret, name, |s| {
            if let Joining::Number(n) = s {
                seen = n.into();
            }
        })
    );
    assert_eq!(g.unwrap(), "home");
    assert_eq!(c, seen);
    let node = Node::start_with(store, net.clone()).await.unwrap();
    Pc { dir, net, node }
}
/// A local service that echoes what it receives.
#[allow(clippy::disallowed_methods)]
async fn echo() -> u16 {
    let l = local::listen(0).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}
async fn works(s: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin)) -> bool {
    let f = async {
        s.write_all(b"ping").await?;
        s.flush().await?;
        let mut b = [0; 4];
        s.read_exact(&mut b).await?;
        Ok::<_, std::io::Error>(b == *b"ping")
    };
    matches!(timeout(Duration::from_secs(5), f).await, Ok(Ok(true)))
}
async fn eventually(what: &str, f: impl Fn() -> bool) {
    // long, for computers busy with something else: normally it is over at once
    for _ in 0..2000 {
        if f() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened: {what}");
}
fn version(p: &Pc) -> (u64, usize) {
    let r = p.node.roster();
    (r.version, r.devices.len())
}

#[tokio::test]
async fn invite_expose_connect() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "laptop").await;
    let port = echo().await;
    // not exposed: refused
    assert!(
        b.node
            .open("pc", port)
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("is not open")
    );
    a.node.expose(port).unwrap();
    let mut s = b.node.open("pc", port).await.unwrap();
    assert!(works(&mut s).await);
    // local port: the same one is taken by the service, so another is picked
    let f = b.node.connect("pc", port, None).await.unwrap();
    assert_ne!(f.local, port);
    let mut tcp = local::connect(f.local).await.unwrap();
    assert!(works(&mut tcp).await);
    assert_eq!(b.node.connect("pc", port, None).await.unwrap(), f);
    // withdrawing the service also closes streams that are already open
    a.node.unexpose(port).unwrap();
    assert!(!works(&mut s).await);
    assert!(b.node.open("pc", port).await.is_err());
    b.node.disconnect("pc", port).unwrap();
    eventually("local port closed", || {
        std::net::TcpListener::bind_ok(f.local)
    })
    .await;
}
trait BindOk {
    fn bind_ok(port: u16) -> bool;
}
impl BindOk for std::net::TcpListener {
    #[allow(clippy::disallowed_methods)]
    fn bind_ok(port: u16) -> bool {
        Self::bind(("127.0.0.1", port)).is_ok()
    }
}

#[tokio::test]
async fn invites_work_once_and_only_for_the_owner() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let inv = a.node.invite(None).await.unwrap();
    let code = inv.code();
    let secret = Secret::parse(&code).unwrap();
    let (d1, n1) = (tmp(), FakeNet::new(&hub));
    // refused by the owner
    let store = open(d1.path()).await;
    let (_, g) = tokio::join!(
        async { inv.wait().await.unwrap().refuse().await },
        Node::join_with(&store, n1.clone(), &secret, "b", |_| {})
    );
    assert!(g.is_err());
    assert_eq!(version(&a), (1, 1));
    assert!(
        load_network(&store).is_err(),
        "a refused device receives nothing"
    );
    // the same code is now useless
    assert!(
        n1.connect(&secret.onion().onion(), &secret.discovery())
            .await
            .is_err()
    );
    let b = join(&hub, &a.node, "b").await;
    assert!(b.node.invite(None).await.is_err());
    assert!(b.node.remove("pc", None).await.is_err());
    // name already taken
    let inv = a.node.invite(None).await.unwrap();
    let secret = Secret::parse(&inv.code()).unwrap();
    let (o, g) = tokio::join!(
        inv.wait(),
        Node::join_with(&store, n1, &secret, "b", |_| {})
    );
    assert!(o.is_err() && g.is_err());
}

/// The line goes silent while the two people compare the numbers.
#[tokio::test]
async fn an_invite_survives_a_broken_line() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    for (name, decide_first) in [("before", false), ("after", true)] {
        let inv = a.node.invite(None).await.unwrap();
        let secret = Secret::parse(&inv.code()).unwrap();
        let (dir, net) = (tmp(), FakeNet::new(&hub));
        let store = open(dir.path()).await;
        let steps = Mutex::new(Vec::new());
        let (n, g) = tokio::join!(
            async {
                let c = inv.wait().await.unwrap();
                eventually("number shown", || !lock(&steps).is_empty()).await;
                net.hole.send(()).unwrap();
                if !decide_first {
                    eventually("back", || lock(&steps).contains(&"back".into())).await;
                }
                let n = c.number().to_owned();
                c.accept().await.unwrap();
                n
            },
            Node::join_with(&store, net.clone(), &secret, name, |s| match s {
                Joining::Number(n) => lock(&steps).push(n.to_owned()),
                Joining::Back => lock(&steps).push("back".into()),
                _ => {}
            })
        );
        g.unwrap();
        // the same number, shown once
        assert_eq!(*lock(&steps), [n, "back".into()]);
        assert!(load_network(&store).is_ok());
    }
    assert_eq!(version(&a), (3, 3));
}
/// Two calls get no answer: the third gets through, and the invite has not lost a try.
#[tokio::test]
async fn joining_does_not_wait_for_a_stuck_call() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let inv = a.node.invite(None).await.unwrap();
    let secret = Secret::parse(&inv.code()).unwrap();
    let (dir, net) = (tmp(), FakeNet::new(&hub));
    net.stuck.store(2, Relaxed);
    let store = open(dir.path()).await;
    let start = Instant::now();
    let (_, g) = tokio::join!(
        async { inv.wait().await.unwrap().accept().await.unwrap() },
        Node::join_with(&store, net.clone(), &secret, "b", |_| {})
    );
    g.unwrap();
    assert!(start.elapsed() < Duration::from_secs(10));
}
/// Two invites at once, two devices with the same name: the second one hears a clear no.
#[tokio::test]
async fn whoever_cannot_be_added_is_told() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let (one, two) = (
        a.node.invite(None).await.unwrap(),
        a.node.invite(None).await.unwrap(),
    );
    let guest = async |code: String| {
        let (dir, net) = (tmp(), FakeNet::new(&hub));
        let store = open(dir.path()).await;
        Node::join_with(&store, net, &Secret::parse(&code).unwrap(), "b", |_| {}).await
    };
    let (c1, c2) = (one.code(), two.code());
    let start = Instant::now();
    let (first, second, ()) = tokio::join!(guest(c1), guest(c2), async {
        let (x, y) = tokio::join!(one.wait(), two.wait());
        x.unwrap().accept().await.unwrap();
        assert!(y.unwrap().accept().await.is_err());
    });
    assert_eq!(first.unwrap(), "home");
    let e = second.unwrap_err().to_string();
    assert!(e.contains("did not accept"), "{e}");
    assert!(start.elapsed() < invite::COME_BACK);
}
/// The new device gets the yes, but its thanks are lost.
#[tokio::test]
async fn the_owner_hears_of_a_late_confirmation() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let inv = a.node.invite(None).await.unwrap();
    let secret = Secret::parse(&inv.code()).unwrap();
    let (dir, net) = (tmp(), FakeNet::new(&hub));
    let store = open(dir.path()).await;
    let (_, g) = tokio::join!(
        async {
            let c = inv.wait().await.unwrap();
            let cut = async {
                while !dir.path().join(ROSTER).exists() {
                    tokio::task::yield_now().await;
                }
                net.hole.send(()).unwrap();
            };
            tokio::join!(async { c.accept().await.unwrap() }, cut);
        },
        Node::join_with(&store, net.clone(), &secret, "b", |_| {})
    );
    g.unwrap();
}
/// Whoever comes back must be the same device, with the same key.
#[tokio::test]
async fn nobody_else_takes_the_place_of_a_candidate() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let inv = a.node.invite(None).await.unwrap();
    let secret = Secret::parse(&inv.code()).unwrap();
    let (d1, d2, net) = (tmp(), tmp(), FakeNet::new(&hub));
    let (s1, s2) = (open(d1.path()).await, open(d2.path()).await);
    let thief = FakeNet::new(&hub);
    let (_, g) = tokio::join!(
        async {
            let c = inv.wait().await.unwrap();
            assert_eq!(c.name(), "b");
            net.hole.send(()).unwrap();
            let steal = Node::join_with(&s2, thief, &secret, "b", |s| {
                assert!(!matches!(s, Joining::Number(_)));
            });
            let _ = timeout(Duration::from_millis(1500), steal).await;
            c.accept().await.unwrap();
        },
        Node::join_with(&s1, net.clone(), &secret, "b", |_| {})
    );
    g.unwrap();
    assert!(load_network(&s2).is_err());
    let n = load_network(&s1).unwrap();
    assert_eq!(
        a.node.roster().named("b").unwrap().id.0,
        n.keys.device.x25519_public().0
    );
}

#[tokio::test]
async fn removal_cuts_open_streams_everywhere() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let x = join(&hub, &a.node, "x").await;
    eventually("b knows x", || version(&b) == (3, 3)).await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    b.node.expose(port).unwrap();
    let (mut to_a, mut to_b) = (
        x.node.open("pc", port).await.unwrap(),
        x.node.open("b", port).await.unwrap(),
    );
    assert!(works(&mut to_a).await && works(&mut to_b).await);
    // and a stream the other way round
    x.node.expose(port).unwrap();
    let mut from_b = b.node.open("x", port).await.unwrap();
    assert!(works(&mut from_b).await);

    let t = Instant::now();
    let (id, serving) = (x.node.0.me, |p: &Pc, id| {
        lock(&p.node.0.sessions).keys().any(|(d, _)| *d == id)
    });
    assert!(serving(&a, id) && serving(&b, id));
    a.node.remove("x", None).await.unwrap();
    // those who stay hang up at once, x only notices when it cannot come back
    eventually("a hung up", || !serving(&a, id)).await;
    assert!(t.elapsed() < Duration::from_secs(1));
    eventually("b hung up", || !serving(&b, id)).await;
    assert!(t.elapsed() < Duration::from_secs(5));
    let mut buf = [0; 1];
    assert!(!matches!(
        timeout(Duration::from_secs(5), to_a.read(&mut buf))
            .await
            .expect("still open"),
        Ok(1..)
    ));
    assert!(!matches!(
        timeout(Duration::from_secs(5), to_b.read(&mut buf))
            .await
            .expect("still open on b"),
        Ok(1..)
    ));
    assert!(!matches!(
        timeout(Duration::from_secs(5), from_b.read(&mut buf))
            .await
            .expect("still open from b"),
        Ok(1..)
    ));
    assert_eq!(version(&b), (4, 2));
    assert!(x.node.open("pc", port).await.is_err());
    assert!(x.node.open("b", port).await.is_err());
    // b keeps working
    assert!(works(&mut b.node.open("pc", port).await.unwrap()).await);
}

#[tokio::test]
async fn a_device_that_was_off_learns_before_opening() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let mut b = join(&hub, &a.node, "b").await;
    let x = join(&hub, &a.node, "x").await;
    eventually("b knows x", || version(&b) == (3, 3)).await;
    let port = echo().await;
    b.node.expose(port).unwrap();
    b.net.online.send_replace(false);
    b.node.clone().shutdown().await;
    a.node.remove("x", None).await.unwrap();
    b.net.online.send_replace(true);
    b.restart().await;
    // x tries at once, while b still has the old list on disk
    assert!(x.node.open("b", port).await.is_err());
    eventually("b updated", || version(&b) == (4, 2)).await;
    assert_eq!(b.node.status().exposed[0].port, port, "settings survive");
}

#[tokio::test]
async fn devices_pass_the_list_on_without_the_owner() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let mut c = join(&hub, &a.node, "c").await;
    let _x = join(&hub, &a.node, "x").await;
    eventually("everyone", || version(&b).0 == 4 && version(&c).0 == 4).await;
    c.net.online.send_replace(false);
    c.node.clone().shutdown().await;
    a.node.remove("x", None).await.unwrap();
    eventually("b updated", || version(&b).0 == 5).await;
    a.net.online.send_replace(false);
    a.node.clone().shutdown().await; // owner switched off
    c.net.online.send_replace(true);
    c.restart().await;
    eventually("c updated by b", || version(&c) == (5, 3)).await;
}

#[tokio::test]
async fn old_lists_are_ignored() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let (id, old) = (a.node.0.me, b.node.news());
    let _c = join(&hub, &a.node, "c").await;
    eventually("b updated", || version(&b).0 == 3).await;
    b.node.offer(&id, old).await.unwrap();
    assert_eq!(version(&b).0, 3);
    let (other, _) = owner(&Hub::default()).await;
    assert!(b.node.offer(&id, other.node.news()).await.is_err());
}

#[tokio::test]
async fn recovery_key_makes_a_new_owner() {
    let hub = Hub::default();
    let (a, recovery) = owner(&hub).await;
    let mut b = join(&hub, &a.node, "b").await;
    let c = join(&hub, &a.node, "c").await;
    eventually("b updated", || version(&b).0 == 3).await;
    b.node.clone().shutdown().await;
    let old = std::mem::replace(&mut b.node, a.node.clone());
    drop(old);
    drop(open(b.dir.path()).await);
    assert!(Node::recover(b.dir.path(), "aaaaa-bbbbb", None).is_err());
    Node::recover(b.dir.path(), &recovery, None).unwrap();
    b.node = Node::start_with(open(b.dir.path()).await, b.net.clone())
        .await
        .unwrap();
    eventually("new owner everywhere", || {
        [&a, &c].iter().all(|p| p.node.roster().epoch == 1)
    })
    .await;
    assert!(
        a.node.invite(None).await.is_err(),
        "the former owner is no longer in charge"
    );
    b.node.remove("pc", None).await.unwrap();
    eventually("c updated", || version(&c).1 == 2).await;
}

#[tokio::test]
async fn no_connection_when_the_path_is_down() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    b.net.online.send_replace(false);
    for l in lock(&b.node.0.links).iter() {
        l.close()
    }
    a.net.online.send_replace(false);
    for l in lock(&a.node.0.links).iter() {
        l.close()
    }
    sleep(Duration::from_millis(100)).await;
    assert!(b.node.open("pc", port).await.is_err());
    assert!(!b.node.status().tor_ready);
    b.net.online.send_replace(true);
    a.net.online.send_replace(true);
    assert!(works(&mut b.node.open("pc", port).await.unwrap()).await);
}

#[tokio::test]
async fn big_transfer_does_not_block_messages() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    let big = b.node.open("pc", port).await.unwrap();
    let (mut r, mut w) = tokio::io::split(big);
    let data: Vec<u8> = (0..8_000_000u32).map(|i| (i % 251) as u8).collect();
    let sent = data.clone();
    let up = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w.shutdown().await.unwrap()
    });
    // until someone reads, the big file is stuck: messages still get through
    sleep(Duration::from_millis(200)).await;
    assert!(!up.is_finished());
    assert!(works(&mut b.node.open("pc", port).await.unwrap()).await);
    let mut got = vec![];
    r.read_to_end(&mut got).await.unwrap();
    assert!(got == data);
}
fn tmp() -> TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[tokio::test]
async fn a_call_that_hangs_uses_the_link_that_arrives() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    eventually("first exchange", || {
        lock(&a.node.0.acked).len() == 1 && lock(&b.node.0.acked).len() == 1
    })
    .await;
    for l in lock(&b.node.0.links).drain(..) {
        l.close()
    }
    eventually("closed", || a.node.live(&b.node.0.me).is_none()).await;
    // b's call hangs: something is keeping the line busy
    let line = lock(&b.node.0.dialing)
        .entry(a.node.0.me)
        .or_default()
        .clone();
    let _busy = line.lock().await;
    let (bn, an, id) = (b.node.clone(), a.node.0.me, b.node.0.me);
    let call = tokio::spawn(async move { bn.link_to(&an).await.is_ok() });
    sleep(Duration::from_millis(100)).await;
    assert!(!call.is_finished());
    a.node.link_to(&id).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), call)
            .await
            .unwrap()
            .unwrap()
    );
}

fn onion(p: &Pc) -> String {
    lock(&p.node.0.book)[&p.node.0.me].onion.clone()
}
/// Which address of `other` does `p` know.
fn knows(p: &Pc, other: &Pc) -> Option<String> {
    let b = lock(&p.node.0.book);
    b.get(&other.node.0.me).map(|a| a.onion.clone())
}
fn listening(p: &Pc) -> usize {
    lock(&p.node.0.listeners).len()
}

#[tokio::test]
async fn removal_gives_everyone_a_new_address() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let mut b = join(&hub, &a.node, "b").await;
    let c = join(&hub, &a.node, "c").await;
    let x = join(&hub, &a.node, "x").await;
    eventually("everyone knows everyone", || {
        [&a, &b, &c, &x]
            .iter()
            .all(|p| version(p).0 == 4 && lock(&p.node.0.book).len() == 4)
    })
    .await;
    let port = echo().await;
    b.node.expose(port).unwrap();
    let mut open_before = c.node.open("b", port).await.unwrap();
    let before = [onion(&a), onion(&b), onion(&c)];
    a.node.remove("x", None).await.unwrap();
    eventually("new addresses, known to all, old ones off", || {
        let all = [&a, &b, &c];
        all.iter().zip(&before).all(|(p, old)| {
            onion(p) != *old
                && listening(p) == 1
                && all.iter().all(|q| knows(q, p) == Some(onion(p)))
        })
    })
    .await;
    // those who stay do not notice
    assert!(works(&mut open_before).await);
    assert!(works(&mut c.node.open("b", port).await.unwrap()).await);
    // the removed device only knows dead addresses, even with its Tor key
    let known: Vec<_> = lock(&x.node.0.book)
        .values()
        .map(|a| a.onion.clone())
        .collect();
    for (p, old) in [&a, &b, &c].iter().zip(&before) {
        assert!(known.contains(old) && !known.contains(&onion(p)));
        assert!(x.net.connect(old, &x.node.0.keys.discovery).await.is_err());
    }
    // a new device does not change addresses; neither does a restart
    let now = onion(&b);
    let _d = join(&hub, &a.node, "d").await;
    b.restart().await;
    assert_eq!(onion(&b), now);
    assert!(works(&mut c.node.open("b", port).await.unwrap()).await);
}

#[tokio::test]
async fn who_was_off_is_found_after_everyone_moved() {
    let hub = Hub::default();
    let (mut a, _) = owner(&hub).await;
    let mut b = join(&hub, &a.node, "b").await;
    let _x = join(&hub, &a.node, "x").await;
    eventually("b knows x", || version(&b) == (3, 3)).await;
    b.net.online.send_replace(false);
    b.node.clone().shutdown().await;
    a.node.remove("x", None).await.unwrap();
    // with b off the old address stays, but not forever
    sleep(Duration::from_millis(300)).await;
    assert_eq!(listening(&a), 2);
    let mut late = serde_json::to_value(&*lock(&a.node.0.mine)).unwrap();
    late["old"][0]["until"] = 0.into();
    *lock(&a.node.0.mine) = serde_json::from_value(late).unwrap();
    a.node.tidy_addresses().unwrap();
    assert_eq!(listening(&a), 1);
    a.restart().await;
    // b comes back knowing only dead addresses: a calls it
    b.net.online.send_replace(true);
    b.restart().await;
    eventually("b found again, with a new address", || {
        version(&b) == (4, 2)
            && knows(&b, &a) == Some(onion(&a))
            && knows(&a, &b) == Some(onion(&b))
            && listening(&b) == 1
    })
    .await;
}

#[tokio::test]
async fn others_cannot_change_an_address() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let c = join(&hub, &a.node, "c").await;
    eventually("everyone", || {
        lock(&a.node.0.book).len() == 3 && lock(&c.node.0.book).len() == 3
    })
    .await;
    let (id_b, id_c, right) = (b.node.0.me, c.node.0.me, onion(&b));
    // c signs an address "of b" with its own key and a higher number
    let fake = Mine::new((9, 9))
        .after(50)
        .signed(&c.node.0.keys.sign)
        .unwrap();
    let mut n = a.node.news();
    n.addresses.insert(id_b, fake.signed);
    a.node.offer(&id_c, n).await.unwrap();
    assert_eq!(knows(&a, &b), Some(right));
    // a number already seen does not go backwards
    let old = a.node.news();
    let newer = lock(&b.node.0.mine).renewed((0, 3));
    b.node.set_mine(newer).unwrap();
    a.node.offer(&id_b, b.node.news()).await.unwrap();
    let now = onion(&b);
    a.node.offer(&id_c, old).await.unwrap();
    assert_eq!(knows(&a, &b), Some(now));
}

#[tokio::test]
async fn services_can_be_for_some_devices_only() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let c = join(&hub, &a.node, "c").await;
    let port = echo().await;
    let to = |names: &[&str]| {
        let v: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        a.node.expose_to(port, &v)
    };
    assert!(to(&[]).is_err() && to(&["nobody"]).is_err() && to(&["pc"]).is_err());
    assert!(a.node.status().exposed.is_empty());
    to(&["b"]).unwrap();
    let mut s = b.node.open("pc", port).await.unwrap();
    assert!(works(&mut s).await);
    let no = c.node.open("pc", port).await.err().unwrap().to_string();
    assert!(no.contains("is not open"), "{no}");
    assert_eq!(a.node.status().exposed[0].only, Some(vec!["b".to_owned()]));
    // changing permissions also affects open streams
    to(&["c"]).unwrap();
    assert!(!works(&mut s).await);
    assert!(b.node.open("pc", port).await.is_err());
    assert!(works(&mut c.node.open("pc", port).await.unwrap()).await);
    // with the only allowed device gone the service closes: it does not open to
    // everyone, nor to a new device with the same name
    a.node.remove("c", None).await.unwrap();
    assert!(a.node.status().exposed.is_empty());
    let c2 = join(&hub, &a.node, "c").await;
    assert!(c2.node.open("pc", port).await.is_err());
    assert!(b.node.open("pc", port).await.is_err());
}

#[tokio::test]
async fn owner_password_guards_invites_and_removals() {
    let hub = Hub::default();
    let (mut a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    a.node.clone().shutdown().await;
    let old = std::mem::replace(&mut a.node, b.node.clone());
    drop(old);
    drop(open(a.dir.path()).await);
    let right = Some("yellow horse");
    Node::set_password(a.dir.path(), None, right).unwrap();
    assert!(Node::set_password(a.dir.path(), Some("other password"), None).is_err());
    assert!(Node::set_password(b.dir.path(), None, right).is_err());
    a.node = Node::start_with(open(a.dir.path()).await, a.net.clone())
        .await
        .unwrap();
    // without the password the network works, but membership cannot change
    let port = echo().await;
    a.node.expose(port).unwrap();
    assert!(works(&mut b.node.open("pc", port).await.unwrap()).await);
    let asks = |r: Result<()>| matches!(r, Err(Error::PasswordNeeded));
    assert!(asks(a.node.invite(None).await.map(drop)));
    assert!(asks(a.node.remove("b", None).await));
    assert!(a.node.remove("b", Some("yellow house")).await.is_err());
    assert_eq!(version(&a), (2, 2));
    a.node.invite(right).await.unwrap();
    a.node.remove("b", right).await.unwrap();
    assert_eq!(version(&a), (3, 1));
}

/// Sends numbered bytes through an echo and does something halfway.
async fn halfway(b: &Pc, port: u16, what: impl AsyncFnOnce()) -> std::io::Result<bool> {
    let (mut r, mut w) = tokio::io::split(b.node.open("pc", port).await.unwrap());
    let data: Vec<u8> = (0..6_000_000u32).map(|i| (i % 251) as u8).collect();
    let sent = data.clone();
    let up = tokio::spawn(async move {
        w.write_all(&sent).await?;
        w.shutdown().await
    });
    let mut got = vec![0; 2_000_000];
    r.read_exact(&mut got).await?;
    what().await;
    r.read_to_end(&mut got).await?;
    up.await.unwrap()?;
    Ok(got == data)
}
fn drop_links(p: &Pc) {
    for l in lock(&p.node.0.links).iter() {
        l.close();
    }
}

#[tokio::test]
async fn a_transfer_survives_broken_links() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    // cut from either side, and again before things settle
    let r = halfway(&b, port, async || {
        drop_links(&b);
        sleep(Duration::from_millis(60)).await;
        drop_links(&a);
        sleep(Duration::from_millis(5)).await;
        drop_links(&b);
    });
    assert!(r.await.unwrap(), "bytes lost, repeated or out of order");
    // nothing is left behind
    eventually("streams forgotten", || {
        lock(&a.node.0.sessions).is_empty() && lock(&b.node.0.sessions).is_empty()
    })
    .await;
}

#[tokio::test]
async fn a_path_that_goes_silent_is_replaced() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    let r = halfway(&b, port, async || {
        a.net.hole.send_replace(());
        b.net.hole.send_replace(());
    });
    let r = timeout(Duration::from_secs(20), r).await;
    assert!(r.expect("stuck").unwrap());
}

#[tokio::test]
async fn calls_without_an_answer_are_helped_by_another() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    works(&mut b.node.open("pc", port).await.unwrap()).await;
    // only b can call, and its first two calls are lost
    a.net.online.send_replace(false);
    b.net.stuck.store(2, std::sync::atomic::Ordering::Relaxed);
    drop_links(&a);
    drop_links(&b);
    let s = timeout(Duration::from_secs(5), b.node.open("pc", port)).await;
    assert!(works(&mut s.expect("stuck").unwrap()).await);
    assert_eq!(b.net.stuck.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn trouble_with_our_own_tor_is_waited_out() {
    use std::sync::atomic::Ordering::Relaxed;
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    works(&mut b.node.open("pc", port).await.unwrap()).await;
    a.net.online.send_replace(false);
    b.net.lost.store(5, Relaxed);
    drop_links(&a);
    drop_links(&b);
    let mut s = b.node.open("pc", port).await.unwrap();
    assert!(works(&mut s).await);
    assert_eq!(b.net.lost.load(Relaxed), 0);
    // the other device is off: that is said right away
    b.net.online.send_replace(false);
    drop_links(&a);
    drop_links(&b);
    let r = timeout(Duration::from_secs(1), b.node.open("pc", port)).await;
    assert!(r.expect("waited for nothing").is_err());
}

#[tokio::test]
async fn a_paused_stream_does_not_outlive_its_permission() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let (one, two) = (echo().await, echo().await);
    a.node.expose(one).unwrap();
    a.node.expose(two).unwrap();
    let mut s1 = b.node.open("pc", one).await.unwrap();
    let mut s2 = b.node.open("pc", two).await.unwrap();
    assert!(works(&mut s1).await && works(&mut s2).await);
    // b is unreachable, its streams wait. Meanwhile one service is withdrawn
    b.net.online.send_replace(false);
    a.net.online.send_replace(false);
    drop_links(&b);
    drop_links(&a);
    a.node.unexpose(one).unwrap();
    eventually("hung up on the service", || {
        lock(&a.node.0.sessions).len() == 1
    })
    .await;
    b.net.online.send_replace(true);
    a.net.online.send_replace(true);
    assert!(!works(&mut s1).await);
    assert!(works(&mut s2).await, "the other one is not affected");
    // a cut never looks like a normal end
    assert!(s1.read(&mut [0; 1]).await.is_err());
}

#[tokio::test]
async fn nobody_can_take_over_a_stream() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let c = join(&hub, &a.node, "c").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    let mut s = b.node.open("pc", port).await.unwrap();
    assert!(works(&mut s).await);
    let (id, name) = (
        a.node.0.me,
        lock(&b.node.0.sessions).keys().next().unwrap().1,
    );
    // c knows the name of b's stream, and that is not enough
    let r = c.node.ask_stream(&id, port, name, Some(4)).await;
    assert!(r.err().unwrap().to_string().contains("was lost"));
    // nor does it work on another port, or with bytes that do not exist
    assert!(
        b.node
            .ask_stream(&id, port + 1, name, Some(4))
            .await
            .is_err()
    );
    assert!(works(&mut s).await);
    let (_link, _) = b.node.ask_stream(&id, port, name, Some(999)).await.unwrap();
    assert!(!works(&mut s).await);
}

#[tokio::test]
async fn who_stops_reading_frees_the_other_side() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    let mut s = b.node.open("pc", port).await.unwrap();
    s.write_all(&[7; 900_000]).await.unwrap();
    drop(s);
    eventually("streams forgotten", || {
        lock(&a.node.0.sessions).is_empty() && lock(&b.node.0.sessions).is_empty()
    })
    .await;
}

/// Two devices on slow paths, a service, and b's network.
async fn slow_pair() -> (Pc, Pc, u16) {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "b").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    // about 0.5 MB/s for each path, like Tor, whoever calls
    for p in [&a, &b] {
        p.net.pace.store(6 * 1024, Relaxed);
    }
    drop_links(&a);
    drop_links(&b);
    (a, b, port)
}
fn lanes(p: &Pc) -> usize {
    let l = lock(&p.node.0.links);
    l.iter().filter(|l| l.is_open() && l.is_extra()).count()
}

#[tokio::test]
async fn big_transfers_use_more_paths() {
    let (a, b, port) = slow_pair().await;
    // a message does not open any
    let mut s = b.node.open("pc", port).await.unwrap();
    assert!(works(&mut s).await);
    sleep(Duration::from_millis(200)).await;
    assert_eq!((lanes(&a), lanes(&b)), (0, 0));
    assert!(
        halfway(&b, port, async || {
            assert_eq!((lanes(&a), lanes(&b)), (3, 3));
        })
        .await
        .unwrap()
    );
    // bytes and not seconds: on a slow computer the processor is the limit
    let all: Vec<_> = lock(&b.node.0.links).iter().cloned().collect();
    let total: u64 = all.iter().map(|l| l.carried()).sum();
    let extra = all.iter().filter(|l| l.is_extra());
    for l in extra {
        let share = l.carried() * 100 / total;
        assert!(share >= 10, "an extra path carried only {share}%");
    }
    // the other streams stay on the main path and still work
    assert!(works(&mut s).await);
    let main = b.node.live(&a.node.0.me).unwrap();
    assert!(!main.is_extra());
    b.node.set_paths(1);
    for l in b.node.extra(&a.node.0.me) {
        l.close();
    }
    assert!(
        halfway(&b, port, async || assert_eq!(lanes(&b), 0))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn bytes_stay_in_order_while_paths_come_and_go() {
    let (a, b, port) = slow_pair().await;
    let r = halfway(&b, port, async || {
        // an extra one, then the main one, then all of them
        b.node.extra(&a.node.0.me)[0].close();
        sleep(Duration::from_millis(50)).await;
        b.node.live(&a.node.0.me).unwrap().close();
        sleep(Duration::from_millis(100)).await;
        drop_links(&a);
    });
    assert!(r.await.unwrap());
    // the paths in use go silent without closing
    let r = halfway(&b, port, async || {
        a.net.hole.send_replace(());
        b.net.hole.send_replace(());
    });
    assert!(
        timeout(Duration::from_secs(25), r)
            .await
            .expect("stuck")
            .unwrap()
    );
    eventually("streams forgotten", || {
        lock(&a.node.0.sessions).is_empty() && lock(&b.node.0.sessions).is_empty()
    })
    .await;
}

#[tokio::test]
async fn extra_paths_obey_permissions_too() {
    let (a, b, port) = slow_pair().await;
    let r = halfway(&b, port, async || {
        assert_eq!(lanes(&a), 3);
        a.node.unexpose(port).unwrap();
        eventually("cut", || lock(&a.node.0.sessions).is_empty()).await;
    });
    assert!(r.await.is_err());
    // the extra links are there, and useless
    let id = a.node.0.me;
    let link = b.node.extra(&id).pop().unwrap();
    let q = Request::Lane {
        port,
        id: [0; 16],
        got: 0,
    };
    let (_, r) = b.node.ask_on(&link, &q).await.unwrap();
    assert!(matches!(r, Reply::Denied(_)));
    // a removed device loses them at once
    a.node.expose(port).unwrap();
    let r = halfway(&b, port, async || {
        a.node.remove("b", None).await.unwrap();
        assert_eq!(lanes(&a), 0);
        assert!(lock(&a.node.0.links).iter().all(|l| !l.is_open()));
    });
    assert!(r.await.is_err());
}

#[tokio::test]
async fn extra_paths_are_few_and_refusable() {
    let (a, b, port) = slow_pair().await;
    // the other side prefers a single one
    a.node.set_paths(1);
    assert!(halfway(&b, port, async || {}).await.unwrap());
    a.node.set_paths(4);
    // however many transfers there are, the hourly limit holds
    let id = a.node.0.me;
    for _ in 0..12 {
        b.node.open_extra(&id, 3);
        sleep(Duration::from_millis(30)).await;
        b.node.extra(&id).iter().for_each(|l| l.close());
    }
    assert_eq!(lock(&b.node.0.opened)[&id].len(), EXTRA_PER_HOUR);
    assert!(
        halfway(&b, port, async || assert_eq!(lanes(&b), 0))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn failed_extra_paths_wait_before_trying_again() {
    let (a, b, port) = slow_pair().await;
    // the link in use still works, new ones cannot be opened
    let mut s = b.node.open("pc", port).await.unwrap();
    assert!(works(&mut s).await);
    b.net.online.send_replace(false);
    assert!(
        halfway(&b, port, async || assert_eq!(lanes(&b), 0))
            .await
            .unwrap()
    );
    // about 12 seconds: at once, then after 0.5, 1.5, 3.5 and 7.5; without waiting, 24
    let tried = lock(&b.node.0.opened)[&a.node.0.me].len();
    assert!((6..=18).contains(&tried), "{tried}");
}

#[tokio::test]
async fn a_trickle_is_not_a_big_transfer() {
    let (_a, b, port) = slow_pair().await;
    let mut s = b.node.open("pc", port).await.unwrap();
    // more than a big transfer in all, but little at a time
    let mut some = [1; 8000];
    for _ in 0..50 {
        s.write_all(&some).await.unwrap();
        s.read_exact(&mut some).await.unwrap();
        sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(lanes(&b), 0);
}

#[tokio::test]
async fn a_quiet_stream_gives_its_lanes_back() {
    let (a, b, port) = slow_pair().await;
    let mut s = b.node.open("pc", port).await.unwrap();
    let (mut r, mut w) = tokio::io::split(&mut s);
    let data = vec![5; 3_000_000];
    let mut got = vec![0; 3_000_000];
    let (x, y) = tokio::join!(w.write_all(&data), r.read_exact(&mut got));
    assert!(x.is_ok() && y.is_ok() && got == data);
    let id = a.node.0.me;
    assert!(b.node.extra(&id).iter().any(|l| l.active() > 0));
    eventually("lanes given back", || {
        b.node.extra(&id).iter().all(|l| l.active() == 0)
    })
    .await;
    // and the stream is still fine
    assert!(works(&mut s).await);
}

// ---------- direct connections: real UDP, on 127.0.0.1 only ----------

/// Two devices, a service on the first, and who allows whom.
async fn two(pc_allows: bool, laptop_allows: bool) -> (Pc, Pc, u16) {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "laptop").await;
    let port = echo().await;
    a.node.expose(port).unwrap();
    if pc_allows {
        a.node.allow_direct(&["laptop".into()]).unwrap();
    }
    if laptop_allows {
        b.node.allow_direct(&["pc".into()]).unwrap();
    }
    (a, b, port)
}
fn is_direct(p: &Pc, other: &str) -> bool {
    let s = p.node.status();
    s.devices.iter().any(|d| d.name == other && d.direct)
}
/// Sends this much through the echo service and checks that it comes back the same.
async fn echoes(s: Stream, size: usize) -> bool {
    let data: Vec<u8> = (0..size).map(|i| (i / 7 % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s);
    let (sent, mut got) = (data.clone(), vec![0; size]);
    let both = async {
        tokio::join!(
            async {
                w.write_all(&sent).await?;
                w.flush().await
            },
            r.read_exact(&mut got)
        )
    };
    let both = timeout(Duration::from_secs(60), both).await;
    let (x, y) = both.expect("too slow: it says nothing about the bytes");
    x.expect("sending");
    y.expect("receiving");
    got == data
}

#[tokio::test]
async fn direct_when_both_allow_it() {
    let (a, b, port) = two(true, true).await;
    // a long transfer starts over a slow Tor, and moves without losing a byte
    a.net.pace.store(2000, Relaxed);
    b.net.pace.store(2000, Relaxed);
    let s = b.node.open("pc", port).await.unwrap();
    let big = tokio::spawn(echoes(s, 10_000_000));
    eventually("direct on both sides", || {
        is_direct(&b, "pc") && is_direct(&a, "laptop")
    })
    .await;
    assert!(big.await.unwrap(), "bytes lost while moving");
    let id = a.node.0.me;
    let d = b.node.direct(&id).unwrap();
    // how much depends on how long the agreement waits behind the file, over Tor
    assert!(d.carried() > 1_000_000, "the transfer did not move");
    assert_eq!(b.node.status().path, "Tor and direct");
    // both asking at the same moment is fine too
    b.node.expose(port).unwrap();
    d.close();
    let (x, y) = tokio::join!(a.node.open("laptop", port), b.node.open("pc", port));
    let (_x, _y) = (x.unwrap(), y.unwrap());
    eventually("direct again", || {
        is_direct(&b, "pc") && is_direct(&a, "laptop")
    })
    .await;
}
#[tokio::test]
async fn never_direct_if_only_one_allows_it() {
    for (pc, laptop) in [(true, false), (false, true), (false, false)] {
        let (a, b, port) = two(pc, laptop).await;
        let s = b.node.open("pc", port).await.unwrap();
        assert!(echoes(s, 300_000).await);
        sleep(Duration::from_millis(1500)).await;
        assert!(!is_direct(&a, "laptop") && !is_direct(&b, "pc"));
        // not even an address, whatever the other one asks
        let (me, other) = if pc { (&a, &b) } else { (&b, &a) };
        let r = me.node.ask(&other.node.0.me, &Request::Direct).await;
        assert!(matches!(r, Ok((_, Reply::Denied(_)))));
    }
}
#[tokio::test]
async fn direct_drops_back_to_tor() {
    let (a, b, port) = two(true, true).await;
    let mut s = b.node.open("pc", port).await.unwrap();
    eventually("direct", || is_direct(&b, "pc")).await;
    assert!(works(&mut s).await);
    // the other one changes its mind: the stream goes on over Tor
    a.node.allow_direct(&[]).unwrap();
    assert!(works(&mut s).await);
    sleep(Duration::from_secs(1)).await;
    assert!(!is_direct(&b, "pc") && !is_direct(&a, "laptop"));
    assert!(works(&mut s).await);
}
#[tokio::test]
async fn removal_closes_direct_links_at_once() {
    let (a, b, port) = two(true, true).await;
    let mut s = b.node.open("pc", port).await.unwrap();
    eventually("direct", || is_direct(&b, "pc") && is_direct(&a, "laptop")).await;
    assert!(works(&mut s).await);
    let l = a.node.direct(&b.node.0.me).unwrap();
    a.node.remove("laptop", None).await.unwrap();
    assert!(!l.is_open());
    assert!(!works(&mut s).await);
    assert!(b.node.open("pc", port).await.is_err());
}
#[tokio::test]
async fn without_tor_nothing_stays_direct() {
    let (a, b, port) = two(true, true).await;
    let _s = b.node.open("pc", port).await.unwrap();
    eventually("direct", || is_direct(&b, "pc") && is_direct(&a, "laptop")).await;
    for p in [&a, &b] {
        p.net.online.send_replace(false);
        p.net.hole.send_replace(());
    }
    eventually("closed", || {
        !is_direct(&b, "pc") && !is_direct(&a, "laptop")
    })
    .await;
    sleep(Duration::from_secs(1)).await;
    assert!(!is_direct(&b, "pc") && !is_direct(&a, "laptop"));
}

/// A web page that says its name and the address it was asked for.
#[allow(clippy::disallowed_methods)]
async fn site(says: &'static str) -> u16 {
    let l = local::listen(0).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let head = names::read_head(&mut s).await.unwrap_or_default();
            let b = format!("{says} for {}", names::host(&head).unwrap_or_default());
            let a = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            );
            let _ = s.write_all(a.as_bytes()).await;
        }
    });
    port
}
async fn ask(s: &mut (impl AsyncRead + AsyncWrite + Unpin), host: &str) -> String {
    ask_for(s, host, 5).await
}
async fn ask_for(s: &mut (impl AsyncRead + AsyncWrite + Unpin), host: &str, secs: u64) -> String {
    let q = format!("GET /a?b HTTP/1.1\r\nHost: {host}\r\n\r\n");
    s.write_all(q.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let mut a = vec![];
    let r = timeout(Duration::from_secs(secs), s.read_to_end(&mut a)).await;
    let _ = r.expect("an answer, and then the end");
    String::from_utf8(a).unwrap()
}
async fn browse(port: u16, host: &str) -> String {
    ask(&mut local::connect(port).await.unwrap(), host).await
}

#[tokio::test]
async fn pages_answer_by_name() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let mut b = join(&hub, &a.node, "laptop").await;
    let (photos, notes) = (site("photos").await, site("notes").await);
    a.node.expose(photos).unwrap();
    a.node.expose(notes).unwrap();
    let f = b.node.connect("pc", photos, None).await.unwrap();
    b.node.connect("pc", notes, None).await.unwrap();
    assert_eq!(f.name, format!("pc-{photos}"));
    assert_eq!(b.node.status().address(&f, false), None); // the door is not open yet
    let door = b.node.serve_names().await.unwrap().http;
    b.node.name_service("pc", photos, "photos").unwrap();
    assert!(b.node.name_service("pc", notes, "photos").is_err());
    assert!(b.node.name_service("pc", 1, "x").is_err());
    assert!(b.node.name_service("pc", notes, "a.b").is_err());

    let page = browse(door, "photos.home.localhost").await;
    assert!(page.ends_with("photos for photos.home.localhost"), "{page}");
    let page = browse(door, &format!("pc-{notes}.home.localhost:{door}")).await;
    assert!(page.contains("notes for pc-"), "{page}");
    let s = b.node.status();
    let f = s.forwards.iter().find(|f| f.name == "photos").unwrap();
    let web = format!("http://photos.home.localhost:{door}");
    assert_eq!(s.address(f, false), Some(web.clone()));
    // the list, a name that does not exist, and somebody else's name pointed at us
    assert!(browse(door, "home.localhost").await.contains(&web));
    let page = browse(door, "nothing.home.localhost").await;
    assert!(page.starts_with("HTTP/1.1 404"), "{page}");
    for evil in ["evil.com", "photos.evil.com", "127.0.0.1", "localhost"] {
        let page = browse(door, evil).await;
        assert!(page.starts_with("HTTP/1.1 421"), "{evil}: {page}");
        assert!(!page.contains("photos"), "{evil}: {page}");
    }
    // same name and same port after a restart
    b.restart().await;
    assert_eq!(b.node.serve_names().await.unwrap().http, door);
    let page = browse(door, "photos.home.localhost").await;
    assert!(page.ends_with("photos for photos.home.localhost"), "{page}");
    // taken back by its owner: a page that explains, not a silent end
    a.node.unexpose(photos).unwrap();
    let page = browse(door, "photos.home.localhost").await;
    assert!(page.starts_with("HTTP/1.1 502"), "{page}");
    assert!(page.contains("is not open to this device"), "{page}");
}

#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn a_domain_with_its_certificate() {
    use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "laptop").await;
    let photos = site("photos").await;
    a.node.expose(photos).unwrap();
    b.node.connect("pc", photos, None).await.unwrap();
    b.node.name_service("pc", photos, "photos").unwrap();
    assert!(b.node.set_domain(Some("example")).await.is_err());
    let set = b.node.set_domain(Some("home.internal")).await.unwrap();
    let (pem, script) = set.unwrap();
    let again = b.node.set_domain(Some("home.internal")).await.unwrap();
    assert_eq!(again.unwrap().0, pem, "same domain, same certificate");
    let n = b.node.status().names.unwrap();
    assert!(script.contains(&format!("dport 443 redirect to :{}", n.https)));

    let https = async |name: &'static str| {
        let tcp = local::connect(n.https).await.unwrap().compat();
        let who = name.try_into().unwrap();
        let tls = names::browser(&pem).connect(who, tcp).await?;
        Ok::<_, std::io::Error>(ask(&mut tls.compat(), name).await)
    };
    let page = https("photos.home.internal").await.unwrap();
    assert!(page.ends_with("photos for photos.home.internal"), "{page}");
    assert!(https("photos.example.com").await.is_err());
    // without the padlock: sent to the address that has it
    let page = browse(n.http, "photos.home.internal").await;
    let to = "Location: https://photos.home.internal/a?b\r\n";
    assert!(
        page.starts_with("HTTP/1.1 308") && page.contains(to),
        "{page}"
    );
    // the DNS, for real
    let u = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let q = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x06photos\x04home\x08internal\0\0\x01\0\x01";
    u.send_to(q, ("127.0.0.1", n.dns)).await.unwrap();
    let mut r = [0; 512];
    let got = timeout(Duration::from_secs(5), u.recv(&mut r)).await;
    assert!(r[..got.unwrap().unwrap()].ends_with(&names::HERE.octets()));

    // the key is readable by the user only, and goes away with the domain
    let key = b.dir.path().join(WEB);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(b.node.set_domain(None).await.unwrap().is_none());
    assert!(!key.exists());
    assert_eq!(b.node.status().names.unwrap().https, 0);
    let page = browse(n.http, "photos.home.localhost").await;
    assert!(page.contains("photos for"), "{page}");
}

#[tokio::test]
async fn a_browser_is_told_to_wait() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let b = join(&hub, &a.node, "laptop").await;
    let photos = site("photos").await;
    a.node.expose(photos).unwrap();
    b.node.connect("pc", photos, None).await.unwrap();
    b.node.name_service("pc", photos, "photos").unwrap();
    let door = b.node.serve_names().await.unwrap().http;
    // from now on nobody gets through Tor
    let slow = |n| {
        for p in [&a, &b] {
            p.net.lost.store(n, std::sync::atomic::Ordering::Relaxed);
        }
    };
    slow(1_000_000);
    for l in lock(&b.node.0.links).drain(..) {
        l.close()
    }
    let gone = || a.node.live(&b.node.0.me).is_none() && b.node.live(&a.node.0.me).is_none();
    eventually("closed", gone).await;
    let visit = "photos.home.localhost\r\nAccept: text/html,*/*";
    let page = ask_for(&mut local::connect(door).await.unwrap(), visit, 8).await;
    assert!(page.starts_with("HTTP/1.1 503"), "{page}");
    assert!(page.contains("\r\nRefresh: 2\r\n"), "{page}");
    slow(0);
    for _ in 0..10 {
        let page = ask_for(&mut local::connect(door).await.unwrap(), visit, 8).await;
        if page.contains("photos for") {
            return;
        }
        assert!(page.starts_with("HTTP/1.1 503"), "{page}");
    }
    panic!("the page never came");
}

#[tokio::test]
async fn the_doors_keep_their_ports() {
    let hub = Hub::default();
    let (a, _) = owner(&hub).await;
    let ports = |n: Names| (n.http, n.https, n.dns);
    a.node.set_domain(Some("home.internal")).await.unwrap();
    let first = ports(a.node.status().names.unwrap());
    for _ in 0..20 {
        a.node.set_domain(Some("home.internal")).await.unwrap();
        assert_eq!(ports(a.node.status().names.unwrap()), first);
    }
    // somebody else has the port for a moment, as when we are started again too soon
    let mine = first.0;
    lock(&a.node.0.names).take();
    let mut other = None;
    for _ in 0..50 {
        other = local::listen(mine).await.ok();
        if other.is_some() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let other = other.unwrap();
    let (n, ()) = tokio::join!(a.node.serve_names(), async {
        sleep(Duration::from_millis(500)).await;
        drop(other);
    });
    assert_eq!(ports(n.unwrap()), first);
}
