//! rustls as a machine that turns bytes into bytes. It has no socket and starts no thread.
//!
//! Everything here is called from `tls/src/engine.rt`. No panic leaves this file, and a session that fails stays failed.
#![forbid(unsafe_code)]

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

type Reason = Box<dyn std::error::Error + Send + Sync>;

/// What a call gives if the session has failed. It is above the length of any slice.
const FAILED: usize = usize::MAX;

// The numbers of `Status` in `tls/src/engine.rt`.
const SHAKING: u8 = 0;
const OPEN: u8 = 1;
const ENDED: u8 = 2;
const BROKEN: u8 = 3;

enum Kind {
    Server(Arc<ServerConfig>),
    Client(Arc<ClientConfig>),
}

/// Who we are, whom we trust and what we speak.
pub struct Config {
    kind: Result<Kind, String>,
}

fn caught<T>(step: impl FnOnce() -> Result<T, Reason>) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(step)) {
        Ok(result) => result.map_err(|reason| reason.to_string()),
        Err(_) => Err("the TLS library panicked".into()),
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, Reason> {
    let all = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    if all.is_empty() { Err("there is no certificate in the PEM text".into()) } else { Ok(all) }
}

fn roots(pem: &[u8]) -> Result<Arc<RootCertStore>, Reason> {
    let mut store = RootCertStore::empty();
    for root in certificates(pem)? {
        store.add(root)?;
    }
    Ok(Arc::new(store))
}

fn system_roots() -> Result<Arc<RootCertStore>, Reason> {
    let mut store = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    store.add_parsable_certificates(found.certs);
    if store.is_empty() { Err("the system has no root certificates".into()) } else { Ok(Arc::new(store)) }
}

fn revoked(pem: &[u8]) -> Result<Vec<CertificateRevocationListDer<'static>>, Reason> {
    Ok(CertificateRevocationListDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?)
}

/// Each name is one byte of length and then its bytes, as in the ALPN extension (RFC 7301, 3.1).
fn protocols(mut wire: &[u8]) -> Result<Vec<Vec<u8>>, Reason> {
    let mut all = Vec::new();
    while let Some((&length, rest)) = wire.split_first() {
        let (name, rest) = rest.split_at_checked(length.into()).ok_or("a protocol's name is cut short")?;
        all.push(name.to_vec());
        wire = rest;
    }
    Ok(all)
}

impl Config {
    /// A server. With `client_roots`, it asks each client for a certificate that ends in one of them, and without
    /// `optional` it refuses clients that have none. `lists` are certificate revocation lists. All are PEM but `alpn`.
    pub fn server(chain: &[u8], key: &[u8], client_roots: &[u8], optional: bool, lists: &[u8], alpn: &[u8]) -> Config {
        let kind = caught(|| {
            let builder = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?;
            let builder = if client_roots.is_empty() {
                builder.with_no_client_auth()
            } else {
                let verifier = WebPkiClientVerifier::builder_with_provider(roots(client_roots)?, provider());
                let lists = revoked(lists)?;
                let verifier = if lists.is_empty() {
                    verifier
                } else {
                    // A list says something about the certificates of its own authority alone. An old list counts as none.
                    verifier.with_crls(lists).only_check_end_entity_revocation().enforce_revocation_expiration()
                };
                let verifier = if optional { verifier.allow_unauthenticated() } else { verifier };
                builder.with_client_cert_verifier(verifier.build()?)
            };
            let mut config = builder.with_single_cert(certificates(chain)?, PrivateKeyDer::from_pem_slice(key)?)?;
            config.alpn_protocols = protocols(alpn)?;
            // There is no resumption, so each connection checks its certificates anew.
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            Ok(Kind::Server(Arc::new(config)))
        });
        Config { kind }
    }

    /// A client. It trusts `trusted`, or the system's roots if that is empty. `chain` and `key` may both be empty.
    pub fn client(trusted: &[u8], chain: &[u8], key: &[u8], alpn: &[u8]) -> Config {
        let kind = caught(|| {
            let store = if trusted.is_empty() { system_roots()? } else { roots(trusted)? };
            let verifier = WebPkiServerVerifier::builder_with_provider(store, provider()).build()?;
            let builder = ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_webpki_verifier(verifier);
            let mut config = if chain.is_empty() && key.is_empty() {
                builder.with_no_client_auth()
            } else {
                builder.with_client_auth_cert(certificates(chain)?, PrivateKeyDer::from_pem_slice(key)?)?
            };
            config.alpn_protocols = protocols(alpn)?;
            config.resumption = rustls::client::Resumption::disabled();
            Ok(Kind::Client(Arc::new(config)))
        });
        Config { kind }
    }

    /// Why this can't be used, or nothing if it can.
    pub fn problem(&self) -> &str {
        match &self.kind {
            Ok(_) => "",
            Err(problem) => problem,
        }
    }
}

/// One connection.
pub struct Session {
    tls: Result<Connection, String>,
}

impl Session {
    /// `name` is the server's, for a client. A server ignores it.
    pub fn new(config: &Config, name: &str) -> Session {
        let tls = match &config.kind {
            Err(problem) => Err(problem.clone()),
            Ok(Kind::Server(config)) => caught(|| Ok(ServerConnection::new(config.clone())?.into())),
            Ok(Kind::Client(config)) => caught(|| {
                let name = ServerName::try_from(name.to_owned())?;
                Ok(ClientConnection::new(config.clone(), name)?.into())
            }),
        };
        Session { tls }
    }

    /// Runs `step`. If that panics, the session is over.
    fn run(&mut self, step: impl FnOnce(&mut Connection) -> usize) -> usize {
        let Ok(tls) = &mut self.tls else { return FAILED };
        match caught(|| Ok(step(tls))) {
            Ok(count) => count,
            Err(problem) => {
                self.tls = Err(problem);
                FAILED
            }
        }
    }

    /// Takes bytes from the peer, and gives how many it took. It takes at least one, unless `bytes` is empty.
    pub fn give(&mut self, mut bytes: &[u8]) -> usize {
        self.run(|tls| match tls.read_tls(&mut bytes) {
            // If this fails, `status` says so, and `take` still gives the alert that tells the peer.
            Ok(taken) => tls.process_new_packets().map_or(FAILED, |_| taken),
            Err(_) => FAILED,
        })
    }

    /// Fills `out` with bytes for the peer, and gives how many. 0 means that there are none.
    pub fn take(&mut self, mut out: &mut [u8]) -> usize {
        self.run(|tls| if tls.wants_write() { tls.write_tls(&mut out).unwrap_or(FAILED) } else { 0 })
    }

    /// Fills `out` with what the peer said, and gives how many bytes. 0 means that `status` tells more.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        self.run(|tls| tls.reader().read(out).unwrap_or(0))
    }

    /// Says something to the peer, and gives how many bytes it accepted.
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        self.run(|tls| tls.writer().write(bytes).unwrap_or(FAILED))
    }

    /// Tells the peer that nothing more will come.
    pub fn close(&mut self) {
        self.run(|tls| {
            tls.send_close_notify();
            0
        });
    }

    /// Where the session is. It is `ENDED` only after the peer's close_notify, which is encrypted and checked like data.
    pub fn status(&mut self) -> u8 {
        let mut status = BROKEN;
        self.run(|tls| {
            status = match tls.process_new_packets() {
                Err(_) => BROKEN,
                Ok(state) if state.peer_has_closed() => ENDED,
                Ok(_) if tls.is_handshaking() => SHAKING,
                Ok(_) => OPEN,
            };
            0
        });
        status
    }

    /// Copies a text about why the session is broken, and gives its length.
    pub fn problem(&mut self, out: &mut [u8]) -> usize {
        let text = match &mut self.tls {
            Err(problem) => problem.clone(),
            Ok(tls) => tls.process_new_packets().err().map_or(String::new(), |error| error.to_string()),
        };
        copy(text.as_bytes(), out)
    }

    /// Copies the name of the protocol that ALPN chose, and gives its length, which is 0 if it chose none.
    pub fn protocol(&self, out: &mut [u8]) -> usize {
        let name = self.tls.as_ref().ok().and_then(|tls| tls.alpn_protocol());
        copy(name.unwrap_or_default(), out)
    }

    /// The length of certificate `place` of the peer's chain, whose first is the peer's own. 0 means that there is none.
    ///
    /// rustls has them only after it has checked the chain and the peer's signature.
    pub fn certificate_length(&self, place: usize) -> usize {
        self.certificate(place).len()
    }

    /// Copies that certificate, as DER, and gives how many bytes it copied.
    pub fn copy_certificate(&self, place: usize, out: &mut [u8]) -> usize {
        copy(self.certificate(place), out)
    }

    fn certificate(&self, place: usize) -> &[u8] {
        let Ok(tls) = &self.tls else { return &[] };
        if tls.is_handshaking() {
            return &[];
        }
        tls.peer_certificates().and_then(|all| all.get(place)).map_or(&[], |it| it.as_ref())
    }
}

fn copy(from: &[u8], to: &mut [u8]) -> usize {
    let count = from.len().min(to.len());
    to[..count].copy_from_slice(&from[..count]);
    count
}
