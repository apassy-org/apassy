#![cfg(target_os = "macos")]
#![deny(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use apassy::host::{Host, HostOptions, Topic};
use serde::Deserialize;

#[allow(unsafe_code)]
mod ffi;
mod ops;

pub use ffi::{
    ApassyMac, ApassyMacEvent, ApassyMacOwnerCheck, apassy_mac_call, apassy_mac_free,
    apassy_mac_free_string, apassy_mac_new,
};

#[derive(Deserialize)]
struct Config {
    data_dir: Option<String>,
    start_broker: bool,
}

impl Config {
    fn options(self) -> Option<HostOptions> {
        let mut options = HostOptions {
            start_broker: self.start_broker,
            ..HostOptions::default()
        };
        if let Some(dir) = self.data_dir {
            if dir.contains('\0') {
                return None;
            }
            let dir = PathBuf::from(dir);
            if !dir.is_absolute() {
                return None;
            }
            options.broker_socket = dir.join("broker.sock");
            options.owner_socket = dir.join("owner.sock");
            options.browser_socket = dir.join("browser.sock");
            options.data_dir = dir;
        }
        Some(options)
    }
}

struct MacCore {
    host: Arc<Mutex<Host>>,
    stop: mpsc::Sender<()>,
    poller: Option<JoinHandle<()>>,
}

impl MacCore {
    fn new(config: &str, emit: impl FnMut(&[&str]) + Send + 'static) -> Option<Self> {
        let options = serde_json::from_str::<Config>(config).ok()?.options()?;
        let (wake, topics) = mpsc::channel();
        let host = Host::start(
            Arc::new(move |topic| {
                let _ = wake.send(topic);
            }),
            options,
        )
        .ok()?;
        let host = Arc::new(Mutex::new(host));
        let (stop, stopped) = mpsc::channel();
        let poll_host = Arc::clone(&host);
        let poller = thread::Builder::new()
            .name("apassy-mac-poll".to_owned())
            .spawn(move || poll_host_until_stop(poll_host, topics, stopped, emit))
            .ok()?;
        Some(Self {
            host,
            stop,
            poller: Some(poller),
        })
    }
}

impl Drop for MacCore {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(poller) = self.poller.take() {
            let _ = poller.join();
        }
        self.host
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .shutdown();
    }
}

fn poll_host_until_stop(
    host: Arc<Mutex<Host>>,
    topics: mpsc::Receiver<Topic>,
    stopped: mpsc::Receiver<()>,
    mut emit: impl FnMut(&[&str]),
) {
    let mut delay = Duration::from_millis(50);
    while stopped.recv_timeout(delay) == Err(mpsc::RecvTimeoutError::Timeout) {
        let mut changed = Vec::new();
        {
            let Ok(mut host) = host.lock() else { return };
            delay = host
                .poll()
                .unwrap_or(Duration::from_millis(250))
                .clamp(Duration::from_millis(50), Duration::from_secs(1));
            // A host operation can send a topic while it holds this mutex. Take the
            // topics now and call Swift only after the operation and guard are gone.
            for topic in topics.try_iter() {
                let name = topic_name(topic);
                if !changed.contains(&name) {
                    changed.push(name);
                }
            }
        }
        if !changed.is_empty() {
            emit(&changed);
        }
    }
}

fn topic_name(topic: Topic) -> &'static str {
    match topic {
        Topic::Session => "session",
        Topic::Items => "items",
        Topic::Questions => "questions",
        Topic::Agents => "agents",
        Topic::Sync => "sync",
        Topic::Updates => "updates",
        Topic::Settings => "settings",
    }
}
