//! What every HTTPS request of the app shares: certificates, errors in
//! words, and text from outside made safe to show.

use std::sync::Arc;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

pub const USER_AGENT: &str = concat!("forhunt-viewer/", env!("CARGO_PKG_VERSION"));

/// rustls with the OS certificate store (D-105).
pub fn tls() -> TlsConfig {
    TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build()
}

/// A network failure in words, without the request.
pub fn error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => "no answer in time".into(),
        ureq::Error::HostNotFound => "host not found: no network?".into(),
        ureq::Error::ConnectionFailed => "no connection".into(),
        ureq::Error::BodyExceedsLimit(_) => "the answer is too large".into(),
        ureq::Error::Io(e) => format!("network error: {}", e.kind()),
        ureq::Error::Tls(_) => "the secure connection failed".into(),
        _ => "network error".into(),
    }
}

/// Neither a control character nor a mark that reorders the text around it.
pub fn printable(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}
