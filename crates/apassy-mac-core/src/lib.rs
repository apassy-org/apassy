#![cfg(target_os = "macos")]
#![deny(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use apassy::host::cards::CardDesk;
use apassy::host::owner_prompt::{OwnerPrompt, OwnerPromptEvent};
use apassy::host::{ConnectAccess, Host, HostOptions, Topic};
use serde::Deserialize;

mod command;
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
    host_home: Option<PathBuf>,
    log_decisions: Option<bool>,
    start_broker: bool,
    #[serde(default)]
    updates: bool,
    #[serde(default)]
    node: bool,
    #[serde(default)]
    real_host_home: bool,
}

impl Config {
    fn options(&self) -> Option<HostOptions> {
        if (self.real_host_home || self.node) && self.data_dir.is_some() {
            return None;
        }
        let mut options = HostOptions {
            start_broker: self.start_broker,
            updates: self.updates,
            services: true,
            ..HostOptions::default()
        };
        if self.node {
            options.node = Some(Arc::new(apassy_relay::embedded::EmbeddedRelay::default()));
        }
        if let Some(dir) = &self.data_dir {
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
            options.connect = ConnectAccess::Off;
        }
        Some(options)
    }
}

struct MacCore {
    host: Arc<Mutex<Host>>,
    domains: Arc<ops::State>,
    owner_prompt: Arc<OwnerPrompt>,
    messages: mpsc::Sender<Msg>,
    poller: Option<JoinHandle<()>>,
}

enum Msg {
    Stop,
    Topic(Topic),
}

impl MacCore {
    fn new(
        config: &str,
        emit: impl FnMut(&[&str]) + Send + 'static,
        owner_check: Option<impl Fn(OwnerPromptEvent<'_>) + Send + Sync + 'static>,
        card_desk: Option<CardDesk>,
    ) -> Option<Self> {
        Self::new_with_connect(config, emit, owner_check, card_desk, None)
    }

    fn new_with_connect(
        config: &str,
        emit: impl FnMut(&[&str]) + Send + 'static,
        owner_check: Option<impl Fn(OwnerPromptEvent<'_>) + Send + Sync + 'static>,
        card_desk: Option<CardDesk>,
        test_connect: Option<ConnectAccess>,
    ) -> Option<Self> {
        let config = serde_json::from_str::<Config>(config).ok()?;
        let mut options = config.options()?;
        if (card_desk.is_some() || test_connect.is_some())
            && (config.data_dir.is_none() || config.updates || config.node)
        {
            return None;
        }
        options.card_desk = card_desk;
        if let Some(connect) = test_connect {
            options.connect = connect;
        }
        if config.host_home.as_ref().is_some_and(|path| {
            !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0)
        }) {
            return None;
        }
        if config.log_decisions.unwrap_or(true) {
            let path = if config.data_dir.is_some() {
                apassy::decision_log::path_in(&options.data_dir)
            } else {
                apassy::decision_log::default_path()
            };
            apassy::decision_log::enable(path);
        }
        let owner_prompt = Arc::new(OwnerPrompt::new(owner_check));
        let (messages, receiver) = mpsc::channel();
        let wake = messages.clone();
        let host = Host::start(
            Arc::new(move |topic| {
                let _ = wake.send(Msg::Topic(topic));
            }),
            options,
        )
        .ok()?;
        let domains = Arc::new(ops::State::new(&ops::Context {
            host: &host,
            owner_prompt: &owner_prompt,
            host_home: config.host_home.as_deref(),
            real_host_home: config.real_host_home,
        }));
        let poll_domains = Arc::clone(&domains);
        let host = Arc::new(Mutex::new(host));
        let poll_host = Arc::clone(&host);
        let poller = thread::Builder::new()
            .name("apassy-mac-poll".to_owned())
            .spawn(move || poll_host_until_stop(poll_host, poll_domains, receiver, emit))
            .ok()?;
        Some(Self {
            host,
            domains,
            owner_prompt,
            messages,
            poller: Some(poller),
        })
    }

    fn prepare_shutdown(&self) {
        self.owner_prompt.shutdown();
        self.domains.prepare_shutdown();
    }

    fn wake_after_panic(&self) {
        let _ = self.messages.send(Msg::Topic(Topic::Session));
    }
}

impl Drop for MacCore {
    fn drop(&mut self) {
        self.prepare_shutdown();
        self.domains.shutdown();
        let _ = self.messages.send(Msg::Stop);
        if let Some(poller) = self.poller.take() {
            let _ = poller.join();
        }
        // The FFI calls and the poller have stopped. A worker can still own a
        // reference, so take the mutex if exclusive access is unavailable.
        let feed = if let Some(host) = Arc::get_mut(&mut self.host) {
            let host = host
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let feed = host.stop_account_feed();
            host.shutdown();
            feed
        } else {
            let mut host = self
                .host
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let feed = host.stop_account_feed();
            host.shutdown();
            feed
        };
        if let Some(feed) = feed {
            let _ = feed.join();
        }
    }
}

fn lock_host(host: &Mutex<Host>) -> Result<MutexGuard<'_, Host>, ops::Error> {
    let guard = host.lock();
    let poisoned = guard.is_err();
    let mut guard = guard.unwrap_or_else(std::sync::PoisonError::into_inner);
    if poisoned {
        // A panic may have interrupted an operation on an unlocked vault.
        // Lock it and send a Session topic before allowing further operations.
        guard.lock()?;
        host.clear_poison();
    }
    Ok(guard)
}

fn poll_host_until_stop(
    host: Arc<Mutex<Host>>,
    domains: Arc<ops::State>,
    messages: mpsc::Receiver<Msg>,
    mut emit: impl FnMut(&[&str]),
) {
    let mut delay = Duration::from_millis(50);
    let mut changed = Vec::new();
    loop {
        let first = match messages.recv_timeout(delay) {
            Ok(msg) => Some(msg),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        for msg in first.into_iter().chain(messages.try_iter()) {
            let Msg::Topic(topic) = msg else { return };
            if topic == Topic::ShowMain && !changed.contains(&"session") {
                changed.push("session");
            }
            let name = topic_name(topic);
            if !changed.contains(&name) {
                changed.push(name);
            }
        }
        let polled = catch_unwind(AssertUnwindSafe(|| {
            let mut host = lock_host(&host)?;
            let next = host.poll();
            domains.tick(&host);
            Ok::<_, ops::Error>(next)
        }));
        delay = match polled {
            Ok(Ok(next)) => next
                .unwrap_or(Duration::from_millis(250))
                .clamp(Duration::from_millis(50), Duration::from_secs(1)),
            _ => Duration::from_millis(50),
        };
        if matches!(polled, Ok(Ok(_))) && !changed.is_empty() {
            emit(&changed);
            changed.clear();
        }
    }
}

fn topic_name(topic: Topic) -> &'static str {
    match topic {
        Topic::Session => "session",
        Topic::Items => "items",
        Topic::Questions => "questions",
        Topic::History => "history",
        Topic::Agents => "agents",
        Topic::Devices => "devices",
        Topic::Sync => "sync",
        Topic::Updates => "updates",
        Topic::Settings => "settings",
        Topic::Cards => "cards",
        Topic::Notices => "notices",
        Topic::Remote => "remote",
        Topic::Tools => "tools",
        Topic::Review => "review",
        Topic::Connect => "connect",
        Topic::ShowMain => "show_main",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_options_require_explicit_flags() {
        let config: Config = serde_json::from_str(r#"{"start_broker":false}"#).unwrap();
        assert!(!config.real_host_home);
        assert!(config.options().unwrap().node.is_none());

        let config: Config =
            serde_json::from_str(r#"{"start_broker":false,"node":true,"real_host_home":true}"#)
                .unwrap();
        assert!(config.options().unwrap().node.is_some());
    }

    #[test]
    fn platform_node_refuses_data_dir_override() {
        let config: Config =
            serde_json::from_str(r#"{"start_broker":false,"data_dir":"/temporary","node":true}"#)
                .unwrap();
        assert!(config.options().is_none());
    }

    #[test]
    fn real_host_home_refuses_data_dir_override() {
        let config: Config = serde_json::from_str(
            r#"{"start_broker":false,"data_dir":"/temporary","real_host_home":true}"#,
        )
        .unwrap();
        assert!(config.options().is_none());
    }
}
