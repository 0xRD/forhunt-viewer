//! API keys of the lookup services, in the OS credential store: Keychain on
//! macOS, Credential Manager on Windows, the Secret Service (GNOME Keyring,
//! KWallet) on Linux. Without a store a key stays in memory until the app
//! closes, and the settings page says so. A key is never written to a file
//! of the app, a log, a message, a URL or the clipboard.
//!
//! The store can block on a question of the OS (locked keychain), so it is
//! only used on worker threads, and only once a lookup or the settings page
//! needs it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::lookup::Service;

/// An API key. Wiped from memory when dropped, never printed.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

impl Secret {
    /// A key as pasted: spaces around it go, anything that cannot be in an
    /// HTTP header is refused (without repeating it).
    pub fn new(text: &str) -> Result<Secret, &'static str> {
        let t = text.trim();
        if t.is_empty() {
            Err("paste a key first")
        } else if t.len() > 512 || !t.bytes().all(|b| b.is_ascii_graphic()) {
            Err("this is not an API key: it holds spaces or unusual characters")
        } else {
            Ok(Secret(Zeroizing::new(t.to_string())))
        }
    }

    /// For the request header only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Where keys are kept. Errors are messages for the user, without the key.
pub trait KeyStore: Send + Sync {
    fn get(&self, s: Service) -> Result<Option<Secret>, String>;
    fn set(&self, s: Service, key: &Secret) -> Result<(), String>;
    fn remove(&self, s: Service) -> Result<(), String>;
}

/// Name of the store, for the settings page.
pub const STORE: &str = if cfg!(target_os = "macos") {
    "the macOS Keychain"
} else if cfg!(windows) {
    "Windows Credential Manager"
} else {
    "the system keyring (Secret Service)"
};

struct OsStore;

impl OsStore {
    fn entry(s: Service) -> Result<keyring_core::Entry, String> {
        #[cfg(target_os = "macos")]
        use apple_native_keyring_store::keychain::Store;
        #[cfg(windows)]
        use windows_native_keyring_store::Store;
        #[cfg(all(unix, not(target_os = "macos")))]
        use zbus_secret_service_keyring_store::Store;
        let store: Arc<keyring_core::CredentialStore> = Store::new().map_err(|e| why(&e))?;
        let user = match s {
            Service::AbuseIpdb => "AbuseIPDB API key",
            Service::VirusTotal => "VirusTotal API key",
        };
        keyring_core::Entry::new_in_store(&store, "forhunt-viewer", user).map_err(|e| why(&e))
    }
}

/// An error in words. The variants that carry the stored bytes are not
/// printed.
fn why(e: &keyring_core::Error) -> String {
    use keyring_core::Error as E;
    match e {
        E::PlatformFailure(e) => format!("{STORE} failed: {e}"),
        E::NoStorageAccess(e) => format!("{STORE} cannot be opened: {e}"),
        E::NoEntry => "no key is saved".into(),
        E::BadEncoding(_) | E::BadDataFormat(..) => "the saved key cannot be read".into(),
        _ => format!("{STORE} cannot be used"),
    }
}

impl KeyStore for OsStore {
    fn get(&self, s: Service) -> Result<Option<Secret>, String> {
        match Self::entry(s)?.get_password() {
            Ok(k) => {
                let k = Zeroizing::new(k);
                Ok(Some(Secret::new(&k)?))
            }
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(e) => Err(why(&e)),
        }
    }

    fn set(&self, s: Service, key: &Secret) -> Result<(), String> {
        Self::entry(s)?
            .set_password(key.expose())
            .map_err(|e| why(&e))
    }

    fn remove(&self, s: Service) -> Result<(), String> {
        match Self::entry(s)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(e) => Err(why(&e)),
        }
    }
}

/// A store in memory: tests never touch the OS one.
#[derive(Default)]
pub struct MemoryStore {
    keys: Mutex<[Option<Secret>; 2]>,
    /// Every call fails with this, as without a credential store.
    pub broken: Option<String>,
}

impl MemoryStore {
    fn slot<T>(&self, f: impl FnOnce(&mut [Option<Secret>; 2]) -> T) -> Result<T, String> {
        match &self.broken {
            Some(e) => Err(e.clone()),
            None => Ok(f(&mut self.keys.lock().unwrap_or_else(|e| e.into_inner()))),
        }
    }
}

impl KeyStore for MemoryStore {
    fn get(&self, s: Service) -> Result<Option<Secret>, String> {
        self.slot(|k| k[s as usize].clone())
    }

    fn set(&self, s: Service, key: &Secret) -> Result<(), String> {
        self.slot(|k| k[s as usize] = Some(key.clone()))
    }

    fn remove(&self, s: Service) -> Result<(), String> {
        self.slot(|k| k[s as usize] = None)
    }
}

/// Reads the key of a service on a worker thread, once per session.
#[derive(Clone)]
pub struct Source {
    store: Arc<dyn KeyStore>,
    session: Arc<Mutex<[Option<Secret>; 2]>>,
    /// The store turned out to hold no key (removed in the OS).
    missing: Arc<[AtomicBool; 2]>,
}

impl Source {
    pub fn get(&self, s: Service) -> Result<Option<Secret>, String> {
        let mut known = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if known[s as usize].is_none() {
            known[s as usize] = self.store.get(s)?;
            self.missing[s as usize].store(known[s as usize].is_none(), Ordering::Relaxed);
        }
        Ok(known[s as usize].clone())
    }
}

/// What the settings page shows of a key.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Status {
    #[default]
    None,
    /// The store is being written.
    Busy,
    /// In the OS store.
    Saved,
    /// In memory only, and why.
    Session(String),
}

/// End of a store job: service, new status, error to show.
type Done = (Service, Status, Option<String>);

pub struct Keys {
    source: Source,
    pub status: [Status; 2],
    pub error: [Option<String>; 2],
    job: Option<Receiver<Done>>,
}

impl Keys {
    /// `saved`: services whose key was put in the store by an earlier run
    /// (known from the settings: asking the store could make the OS ask
    /// the user something at start-up).
    pub fn new(saved: [bool; 2]) -> Keys {
        let store: Arc<dyn KeyStore> = if cfg!(test) {
            Arc::new(MemoryStore::default())
        } else {
            Arc::new(OsStore)
        };
        Keys::with(store, saved)
    }

    pub fn with(store: Arc<dyn KeyStore>, saved: [bool; 2]) -> Keys {
        Keys {
            source: Source {
                store,
                session: Default::default(),
                missing: Default::default(),
            },
            status: saved.map(|s| if s { Status::Saved } else { Status::None }),
            error: Default::default(),
            job: None,
        }
    }

    pub fn source(&self) -> Source {
        self.source.clone()
    }

    pub fn has(&self, s: Service) -> bool {
        self.status[s as usize] != Status::None
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    fn spawn(&mut self, s: Service, f: impl FnOnce() -> Done + Send + 'static) {
        let (tx, rx) = channel();
        self.status[s as usize] = Status::Busy;
        self.error[s as usize] = None;
        let _ = std::thread::Builder::new()
            .name("fhv-keys".into())
            .spawn(move || {
                let _ = tx.send(f());
            });
        self.job = Some(rx);
    }

    /// Keeps a key: in the OS store, else in memory for this session.
    pub fn save(&mut self, s: Service, key: Secret) {
        let src = self.source.clone();
        self.spawn(s, move || {
            let r = src.store.set(s, &key);
            src.session.lock().unwrap_or_else(|e| e.into_inner())[s as usize] = Some(key);
            match r {
                Ok(()) => (s, Status::Saved, None),
                Err(e) => (s, Status::Session(e), None),
            }
        });
    }

    pub fn remove(&mut self, s: Service) {
        let src = self.source.clone();
        let was = self.status[s as usize].clone();
        self.spawn(s, move || {
            src.session.lock().unwrap_or_else(|e| e.into_inner())[s as usize] = None;
            match (src.store.remove(s), was) {
                // It never got into the store.
                (Err(_), Status::Session(_)) | (Ok(()), _) => (s, Status::None, None),
                (Err(e), was) => (s, was, Some(format!("not removed: {e}"))),
            }
        });
    }

    /// Collects a finished job: true once when a status changed.
    pub fn poll(&mut self) -> bool {
        for s in Service::ALL {
            if self.source.missing[s as usize].swap(false, Ordering::Relaxed)
                && self.status[s as usize] == Status::Saved
            {
                self.status[s as usize] = Status::None;
                return true;
            }
        }
        let Some(rx) = &self.job else { return false };
        match rx.try_recv() {
            Ok((s, status, error)) => {
                self.status[s as usize] = status;
                self.error[s as usize] = error;
                self.job = None;
                true
            }
            Err(TryRecvError::Empty) => false,
            Err(TryRecvError::Disconnected) => {
                self.job = None;
                for s in &mut self.status {
                    if *s == Status::Busy {
                        *s = Status::None;
                    }
                }
                true
            }
        }
    }
}
