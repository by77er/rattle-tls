//! rustls as a machine that only turns bytes into bytes: it has no socket, no clock of ours and no thread.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

pub struct Session {
    tls: Option<ServerConnection>,
}

/// What every call gives if the session has failed. It is above any length.
const FAILED: usize = usize::MAX;

fn connection(certificate: &[u8], key: &[u8]) -> Option<ServerConnection> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let certificate = CertificateDer::from(certificate.to_vec());
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.to_vec()));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .ok()?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    ServerConnection::new(Arc::new(config)).ok()
}

/// Runs `step`, and ends the session if it panics, so that no panic reaches Rattle.
fn guarded(session: &mut Session, step: impl FnOnce(&mut ServerConnection) -> usize) -> usize {
    let Some(tls) = &mut session.tls else { return FAILED };
    catch_unwind(AssertUnwindSafe(|| step(tls))).unwrap_or_else(|_| {
        session.tls = None;
        FAILED
    })
}

impl Session {
    /// A server's side, from a certificate and its PKCS #8 key, both as DER.
    pub fn new(certificate: &[u8], key: &[u8]) -> Session {
        Session { tls: catch_unwind(|| connection(certificate, key)).unwrap_or(None) }
    }

    /// Takes bytes from the peer, and gives how many it took.
    pub fn give(&mut self, mut bytes: &[u8]) -> usize {
        guarded(self, |tls| {
            let Ok(taken) = tls.read_tls(&mut bytes) else { return FAILED };
            // The alert that says why it failed can still be taken.
            if tls.process_new_packets().is_err() { FAILED } else { taken }
        })
    }

    /// Fills `out` with bytes for the peer, and gives how many.
    pub fn take(&mut self, mut out: &mut [u8]) -> usize {
        guarded(self, |tls| {
            if !tls.wants_write() {
                return 0;
            }
            tls.write_tls(&mut out).unwrap_or(FAILED)
        })
    }

    /// Fills `out` with what the peer said, and gives how many bytes. 0 may only mean "not yet".
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        guarded(self, |tls| tls.reader().read(out).unwrap_or(0))
    }

    /// Says something to the peer, and gives how many bytes it accepted.
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        guarded(self, |tls| tls.writer().write(bytes).unwrap_or(FAILED))
    }

    /// 0 while the handshake runs; then 2 for HTTP/2, 1 for HTTP/1.1 and 3 for neither.
    pub fn protocol(&self) -> u8 {
        match &self.tls {
            Some(tls) if !tls.is_handshaking() => match tls.alpn_protocol() {
                Some(b"h2") => 2,
                Some(b"http/1.1") => 1,
                _ => 3,
            },
            _ => 0,
        }
    }
}
