//! rustls as a machine that turns bytes into bytes. It has no socket and starts no thread.
//!
//! Everything here is called from `tls/src/engine.rt`. No panic of the library leaves this file, as
//! long as the program is built with `panic=unwind`, and a session that fails stays failed. Its texts hold no input.
#![forbid(unsafe_code)]

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WebPkiServerVerifier, verify_server_cert_signed_by_trust_anchor};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert, ResolvesServerCertUsingSni, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection};
use rustls::{DigitallySignedStruct, SignatureScheme};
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
    /// A client that looks for a workload, so it has no name to give or to check.
    Workload(Arc<ClientConfig>),
}

/// Who we are, whom we trust and what we speak.
pub struct Config {
    kind: Result<Kind, String>,
}

fn caught<T>(step: impl FnOnce() -> Result<T, Reason>) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(|| step().map_err(|reason| reason.to_string()))) {
        Ok(result) => result,
        Err(_) => Err("the TLS library panicked".into()),
    }
}

fn discard<T>(it: T) {
    let _ = catch_unwind(AssertUnwindSafe(|| drop(it)));
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// The library's own text can quote the input, which may be a private key. So this gives none of it.
fn unreadable(_: pem::Error, what: &str) -> Reason {
    format!("can't read the PEM text of {what}").into()
}

fn items<T: PemObject>(text: &[u8], what: &str) -> Result<Vec<T>, Reason> {
    let all = T::pem_slice_iter(text).collect::<Result<Vec<T>, _>>().map_err(|error| unreadable(error, what))?;
    if all.is_empty() { Err(format!("there is no PEM text of {what}").into()) } else { Ok(all) }
}

fn certificates(text: &[u8]) -> Result<Vec<CertificateDer<'static>>, Reason> {
    items(text, "a certificate")
}

fn private_key(text: &[u8]) -> Result<PrivateKeyDer<'static>, Reason> {
    PrivateKeyDer::from_pem_slice(text).map_err(|error| unreadable(error, "a private key"))
}

fn roots(pem: &[u8]) -> Result<Arc<RootCertStore>, Reason> {
    let mut store = RootCertStore::empty();
    for root in certificates(pem)? {
        store.add(root)?;
    }
    Ok(Arc::new(store))
}

/// As OpenSSL does, this takes other roots if `SSL_CERT_FILE` or `SSL_CERT_DIR` say so.
fn system_roots() -> Result<Arc<RootCertStore>, Reason> {
    let mut store = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    store.add_parsable_certificates(found.certs);
    if store.is_empty() {
        let reasons: Vec<String> = found.errors.iter().map(|error| error.to_string()).collect();
        return Err(format!("the system has no root certificates that can be read. {}", reasons.join(", ")).into());
    }
    Ok(Arc::new(store))
}

/// The library would use only the first of an authority's lists, whichever is newer. So two of them are an error.
fn revoked(text: &[u8]) -> Result<Vec<CertificateRevocationListDer<'static>>, Reason> {
    let lists: Vec<CertificateRevocationListDer<'static>> = items(text, "a revocation list")?;
    let mut authorities = std::collections::BTreeSet::new();
    for list in &lists {
        let list = webpki::CertRevocationList::from(webpki::BorrowedCertRevocationList::from_der(list)?);
        if !authorities.insert(list.issuer().to_vec()) {
            return Err("there are two revocation lists of one authority".into());
        }
    }
    Ok(lists)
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

/// Certificates by the name that a client asks for (SNI), and one for any other name or none.
#[derive(Debug)]
struct ByName {
    named: ResolvesServerCertUsingSni,
    other: Arc<CertifiedKey>,
}

impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.named.resolve(hello).unwrap_or_else(|| self.other.clone()))
    }
}

fn certified(chain: &[u8], key: &[u8]) -> Result<CertifiedKey, Reason> {
    Ok(CertifiedKey::from_der(certificates(chain)?, private_key(key)?, &provider())?)
}

/// A length of `size` bytes, most significant first, and then that many bytes.
fn field(wire: &[u8], size: usize) -> Result<(&[u8], &[u8]), Reason> {
    let (length, rest) = wire.split_at_checked(size).ok_or("a named certificate is cut short")?;
    let length = length.iter().fold(0usize, |all, &byte| all << 8 | usize::from(byte));
    Ok(rest.split_at_checked(length).ok_or("a named certificate is cut short")?)
}

/// Each is a name, with one byte of length, and its chain and key, each with four.
fn named(mut wire: &[u8]) -> Result<ResolvesServerCertUsingSni, Reason> {
    let mut all = ResolvesServerCertUsingSni::new();
    let mut names: Vec<String> = Vec::new();
    while !wire.is_empty() {
        let (name, rest) = field(wire, 1)?;
        let (chain, rest) = field(rest, 4)?;
        let (key, rest) = field(rest, 4)?;
        wire = rest;
        let name = std::str::from_utf8(name).map_err(|_| "a name is not a DNS name")?.to_ascii_lowercase();
        if names.contains(&name) {
            return Err("two certificates have the same name".into());
        }
        // This also checks that the certificate is for the name, and that the name is a DNS name.
        all.add(&name, certified(chain, key)?).map_err(|_| "a named certificate is not for its name")?;
        names.push(name);
    }
    Ok(all)
}

/// Checks a server's chain up to `roots`, and its signature, but **no name**. Whoever uses this has to check who the
/// server is, which `tls/src/spiffe.rt` does.
#[derive(Debug)]
struct Nameless {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Nameless {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let leaf = rustls::server::ParsedCertificate::try_from(leaf)?;
        let algorithms = self.provider.signature_verification_algorithms.all;
        verify_server_cert_signed_by_trust_anchor(&leaf, &self.roots, others, now, algorithms)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is off".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, leaf, signature, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The authorities of one trust domain.
pub struct Roots {
    store: Result<Arc<RootCertStore>, String>,
}

impl Roots {
    pub fn new(trusted: &[u8]) -> Roots {
        Roots { store: caught(|| roots(trusted)) }
    }

    /// Why these can't be used, or nothing if they can.
    pub fn problem(&self) -> &str {
        match &self.store {
            Ok(_) => "",
            Err(problem) => problem,
        }
    }
}

impl Drop for Roots {
    fn drop(&mut self) {
        discard(std::mem::replace(&mut self.store, Err(String::new())));
    }
}

impl Config {
    /// A server. With `client_roots`, it asks each client for a certificate that ends in one of them, and without
    /// `optional` it refuses clients that have none. `lists` are certificate revocation lists, at most one of each authority, or
    /// nothing for no such check. `names` are certificates for the names that clients ask for, and `chain` is for any other.
    /// All are PEM but `alpn` and `names`.
    pub fn server(
        chain: &[u8],
        key: &[u8],
        names: &[u8],
        client_roots: &[u8],
        optional: bool,
        lists: &[u8],
        alpn: &[u8],
    ) -> Config {
        let kind = caught(|| {
            let builder = ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?;
            let builder = if client_roots.is_empty() {
                builder.with_no_client_auth()
            } else {
                let verifier = WebPkiClientVerifier::builder_with_provider(roots(client_roots)?, provider());
                let verifier = if lists.is_empty() {
                    verifier
                } else {
                    // This asks for a current list of each authority between the client and the root, and of the root.
                    verifier.with_crls(revoked(lists)?).enforce_revocation_expiration()
                };
                let verifier = if optional { verifier.allow_unauthenticated() } else { verifier };
                builder.with_client_cert_verifier(verifier.build()?)
            };
            let other = Arc::new(certified(chain, key)?);
            let mut config = builder.with_cert_resolver(Arc::new(ByName { named: named(names)?, other }));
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
                builder.with_client_auth_cert(certificates(chain)?, private_key(key)?)?
            };
            config.alpn_protocols = protocols(alpn)?;
            config.resumption = rustls::client::Resumption::disabled();
            Ok(Kind::Client(Arc::new(config)))
        });
        Config { kind }
    }

    /// A client that looks for a workload. A server's chain has to end in `trusted`, but its name isn't checked, and the
    /// client tells it no name by SNI.
    pub fn workload(trusted: &[u8], chain: &[u8], key: &[u8], alpn: &[u8]) -> Config {
        let kind = caught(|| {
            let verifier = Nameless { roots: roots(trusted)?, provider: provider() };
            let mut config = ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_client_auth_cert(certificates(chain)?, private_key(key)?)?;
            config.alpn_protocols = protocols(alpn)?;
            config.resumption = rustls::client::Resumption::disabled();
            config.enable_sni = false;
            Ok(Kind::Workload(Arc::new(config)))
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

impl Drop for Config {
    fn drop(&mut self) {
        discard(std::mem::replace(&mut self.kind, Err(String::new())));
    }
}

/// One connection.
pub struct Session {
    tls: Result<Connection, String>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.end(String::new());
    }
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
            Ok(Kind::Workload(config)) => caught(|| {
                // The library needs a name here. This one is reserved, and is neither sent nor checked.
                let name = ServerName::try_from("workload.invalid")?;
                Ok(ClientConnection::new(config.clone(), name)?.into())
            }),
        };
        Session { tls }
    }

    fn end(&mut self, problem: String) {
        discard(std::mem::replace(&mut self.tls, Err(problem)));
    }

    /// Runs `step`. If that panics or gives an error, the session is over at once, with no alert.
    fn run(&mut self, step: impl FnOnce(&mut Connection) -> Result<usize, Reason>) -> usize {
        let Ok(tls) = &mut self.tls else { return FAILED };
        match caught(|| step(tls)) {
            Ok(count) => count,
            Err(problem) => {
                self.end(problem);
                FAILED
            }
        }
    }

    /// Takes bytes from the peer, and gives how many it took. It takes at least one, unless `bytes` is
    /// empty or the peer has said that there would be no more.
    pub fn give(&mut self, mut bytes: &[u8]) -> usize {
        self.run(|tls| {
            let taken = tls.read_tls(&mut bytes)?;
            // If this fails, `status` says so, and `take` still gives the alert that tells the peer.
            Ok(tls.process_new_packets().map_or(FAILED, |_| taken))
        })
    }

    /// Fills `out` with bytes for the peer, and gives how many. 0 means that there are none, or no room.
    pub fn take(&mut self, mut out: &mut [u8]) -> usize {
        self.run(|tls| Ok(if tls.wants_write() { tls.write_tls(&mut out)? } else { 0 }))
    }

    /// Fills `out` with what the peer said, and gives how many bytes. 0 means that `status` tells more.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        self.run(|tls| Ok(tls.reader().read(out).unwrap_or(0)))
    }

    /// Says something to the peer, and gives how many bytes it accepted. This is for an open session: before that they
    /// would wait here, and be lost if the handshake failed.
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        self.run(|tls| Ok(tls.writer().write(bytes)?))
    }

    /// Tells the peer that nothing more will come.
    pub fn close(&mut self) {
        self.run(|tls| {
            tls.send_close_notify();
            Ok(0)
        });
    }

    /// Where the session is. It is `ENDED` only after the peer's close_notify, which is encrypted and checked like data.
    /// `read` may still have something then, so empty it first.
    pub fn status(&mut self) -> u8 {
        let mut status = BROKEN;
        self.run(|tls| {
            status = match tls.process_new_packets() {
                Err(_) => BROKEN,
                Ok(state) if state.peer_has_closed() => ENDED,
                Ok(_) if tls.is_handshaking() => SHAKING,
                Ok(_) => OPEN,
            };
            Ok(0)
        });
        status
    }

    /// Copies a text about why the session is broken, and gives its length.
    pub fn problem(&mut self, out: &mut [u8]) -> usize {
        let mut text = String::new();
        self.run(|tls| {
            text = tls.process_new_packets().err().map_or(String::new(), |error| error.to_string());
            Ok(0)
        });
        if let Err(problem) = &self.tls {
            text.clone_from(problem);
        }
        copy(text.as_bytes(), out)
    }

    /// Copies the name of the protocol that ALPN chose, and gives its length, which is 0 if it chose none.
    /// A server chooses before it knows who the client is.
    pub fn protocol(&self, out: &mut [u8]) -> usize {
        let name = self.tls.as_ref().ok().and_then(|tls| tls.alpn_protocol());
        copy(name.unwrap_or_default(), out)
    }

    /// The length of the peer's own certificate. 0 means that there is none.
    ///
    /// rustls has it only after it has checked its chain and the peer's signature. Others that the peer sent aren't
    /// told: some may have no part in the chain that was checked.
    pub fn certificate_length(&self) -> usize {
        self.certificate().len()
    }

    /// Copies that certificate, as DER, and gives how many bytes it copied.
    pub fn copy_certificate(&self, out: &mut [u8]) -> usize {
        copy(self.certificate(), out)
    }

    /// Whether `leaf` is the peer's own certificate, and its chain ends in one of `roots`, now and for the peer's side.
    pub fn vouch(&self, leaf: &[u8], roots: &Roots) -> bool {
        let (Ok(tls), Ok(roots)) = (&self.tls, &roots.store) else { return false };
        let checked = caught(|| {
            let (own, others) = tls.peer_certificates().and_then(|all| all.split_first()).ok_or("no certificate")?;
            if own.as_ref() != leaf {
                return Err("another certificate".into());
            }
            let usage = match tls {
                Connection::Server(_) => webpki::KeyUsage::client_auth(),
                Connection::Client(_) => webpki::KeyUsage::server_auth(),
            };
            let algorithms = provider().signature_verification_algorithms.all;
            webpki::EndEntityCert::try_from(own)?
                .verify_for_usage(algorithms, &roots.roots, others, UnixTime::now(), usage, None, None)?;
            Ok(())
        });
        checked.is_ok()
    }

    fn certificate(&self) -> &[u8] {
        let Ok(tls) = &self.tls else { return &[] };
        if tls.is_handshaking() {
            return &[];
        }
        tls.peer_certificates().and_then(|all| all.first()).map_or(&[], |it| it.as_ref())
    }
}

fn copy(from: &[u8], to: &mut [u8]) -> usize {
    let count = from.len().min(to.len());
    to[..count].copy_from_slice(&from[..count]);
    count
}
