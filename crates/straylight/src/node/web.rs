//! The doors that answer by name, on 127.0.0.1. How names, certificate and the small DNS
//! are made is in `names.rs`.
use super::*;

/// How long a browser stays on an empty page before we say what is going on.
const PATIENCE: Duration = Duration::from_secs(4);

impl Node {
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
}
