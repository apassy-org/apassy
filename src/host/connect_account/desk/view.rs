use std::path::Path;

use crate::connect::{AccountState, AccountView, ConnectError, PlanView, PlansView};
use crate::host::date::day;

use super::super::{AccountDevice, AccountPlan, AccountPlanOffer};
use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum FileState {
    Unknown,
    Empty,
    Current(Box<AccountState>),
    Old(Option<FileIdentity>),
    Unreadable,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct FileIdentity {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileState {
    pub(super) fn read(path: &Path) -> Self {
        match AccountState::load(path) {
            Ok(Some(file)) => Self::Current(Box::new(file)),
            Ok(None) => Self::Empty,
            Err(ConnectError::AccountFileUnreadable) => Self::Unreadable,
            Err(_) => {
                Self::Old(
                    std::fs::symlink_metadata(path)
                        .ok()
                        .map(|metadata| FileIdentity {
                            len: metadata.len(),
                            modified: metadata.modified().ok(),
                        }),
                )
            }
        }
    }

    pub(super) fn local(&self) -> Option<&AccountState> {
        match self {
            Self::Current(account) => Some(account),
            _ => None,
        }
    }
}

pub(super) struct View {
    pub account: AccountView,
    pub checked_at: u64,
}

impl State {
    pub(super) fn snapshot(&self, host: &Host, session: &AccountSession) -> AccountSnapshot {
        let local = self.file.local();
        let view = local.and_then(|local| {
            self.view
                .as_ref()
                .filter(|view| view.account.account_id == local.account_id)
        });
        let (state, text) = match (&self.file, self.scope, session.state()) {
            (_, _, _) if session.store().is_none() => (
                "unsupported",
                Some("Accounts need the installed Apassy app."),
            ),
            (_, Scope::Locked, _) => ("locked", Some("Unlock a vault to see your account.")),
            (FileState::Unknown, _, _) => ("loading", Some("Opening your account…")),
            (FileState::Empty, _, _) => ("none", None),
            (FileState::Old(_), _, _) => (
                "old",
                Some("This account was saved by an earlier version. Add this Mac again."),
            ),
            (FileState::Unreadable, _, _) => (
                "unreachable",
                Some("Apassy cannot read the account file. Try again."),
            ),
            (_, _, SessionState::Removed(_)) => (
                "removed",
                Some("This Mac was removed from the account. Vaults stay here and do not sync."),
            ),
            (_, Scope::FirstRun, SessionState::Closed) => {
                ("locked", Some("Unlock a vault to see your account."))
            }
            (_, _, SessionState::Opening) => ("loading", Some("Opening your account…")),
            (_, _, SessionState::SignedOut(_) | SessionState::Closed) => (
                "signed_out",
                Some("This Mac could not open the account key."),
            ),
            (_, _, SessionState::Open) if self.unreachable => {
                ("unreachable", Some("Apassy Connect cannot be reached."))
            }
            (_, _, SessionState::Open) if view.is_none() => {
                ("loading", Some("Opening your account…"))
            }
            (_, _, SessionState::Open) => ("open", None),
        };
        let details_visible = !matches!(state, "locked" | "unsupported");
        let view = view.filter(|_| details_visible);
        let local = local.filter(|_| details_visible);
        let devices = match (view, local) {
            (Some(view), Some(local)) => {
                let mut devices: Vec<_> = view
                    .account
                    .devices
                    .iter()
                    .filter(|device| device.verified)
                    .map(|device| {
                        let this = device.device_id == local.device_id
                            && device.public_key == local.public_key;
                        AccountDevice {
                            id: device.device_id.clone(),
                            name: plain(device.shown_name()),
                            this,
                            added_at: Some(device.created_at),
                            seen_at: device.last_seen_at,
                            removable: !this && state == "open",
                        }
                    })
                    .collect();
                devices.sort_by_key(|device| !device.this);
                devices
            }
            _ => Vec::new(),
        };

        AccountSnapshot {
            state: state.into(),
            text: text.map(str::to_owned),
            name: view
                .map(|view| plain(&view.account.name))
                .or_else(|| local.and_then(|local| local.name.as_deref().map(plain))),
            account_id: local.map(|local| local.account_id.clone()),
            checked_at: view.map(|view| view.checked_at),
            plan: view.map(|view| plan(&view.account.plan)),
            only_device: devices.len() == 1 && devices[0].this,
            devices,
            recovery: match (local, view) {
                (Some(local), _) if local.recovery_unseen => "unseen",
                (_, Some(view)) if view.account.recovery_changed.is_some() => "changed",
                _ => "ok",
            }
            .to_owned(),
            group: view
                .and_then(|view| view.account.group.as_ref())
                .map(|group| plan_name(&group.kind)),
            shared_vaults: local.map_or(0, |local| {
                connect_links(host, &local.origin)
                    .filter(|link| {
                        local.stores.iter().any(|store| {
                            store.team_id == link.team_id
                                && (!store.is_own() || !store.members.is_empty())
                        })
                    })
                    .count() as u64
            }),
            synced_vaults: local
                .map_or(0, |local| connect_links(host, &local.origin).count() as u64),
            can_recover: state == "none" && matches!(self.scope, Scope::Vault(_)),
            flow: self.flow.as_ref().map(|flow| flow.wire.clone()),
        }
    }
}

pub(super) fn connect_links<'h>(
    host: &'h Host,
    origin: &'h str,
) -> impl Iterator<Item = &'h crate::vaults::RelayLink> {
    host.registry()
        .entries()
        .iter()
        .filter_map(|entry| entry.sync_relay())
        .filter(move |link| link.connect && link.url.trim_end_matches('/') == origin)
}

pub(super) fn plain(text: &str) -> String {
    text.chars()
        .filter(|character| !crate::browser::wire::hides_text(*character))
        .take(160)
        .collect()
}

fn plan_name(id: &str) -> String {
    match id {
        "personal" => "Personal".into(),
        "family" => "Family".into(),
        "team" => "Team".into(),
        "none" => "No Plan".into(),
        other => plain(other),
    }
}

fn plan(view: &PlanView) -> AccountPlan {
    let id = view.plan.as_deref().unwrap_or("none");
    let status = view.status.as_str();
    let until = match status {
        "past_due" => view.grace_until,
        "read_only" => view.read_only_until.or(view.delete_at),
        "suspended" => view.delete_at,
        _ => view.ends_at.or(view.renews_at),
    };
    let text = match status {
        "none" => Some("Choose a plan to sync through Apassy Connect.".into()),
        "pending" => Some("Waiting for the payment.".into()),
        "past_due" => Some(until.map_or_else(
            || "The payment failed. Update the payment method.".into(),
            |until| format!("The payment failed. Update the payment method by {}.", day(until)),
        )),
        "read_only" => Some("Your plan ended. Changes from other devices still arrive. Changes from this Mac stay here.".into()),
        "suspended" => Some(until.map_or_else(
            || "Sync is paused.".into(),
            |until| format!("Sync is paused. The copies at Apassy Connect are deleted on {}.", day(until)),
        )),
        "active" | "trialing" => None,
        other => Some(plain(other)),
    };
    AccountPlan {
        id: plain(id),
        name: plan_name(id),
        status: plain(status),
        until,
        text,
        can_buy: matches!(status, "none" | "read_only"),
        can_manage: view.plan.is_some(),
    }
}

pub(super) fn offers(view: &PlansView) -> Vec<AccountPlanOffer> {
    view.plans
        .iter()
        .filter(|plan| plan.plan == "personal")
        .flat_map(|plan| {
            plan.prices
                .iter()
                .filter(|price| matches!(price.interval.as_str(), "month" | "year"))
                .map(|price| AccountPlanOffer {
                    id: plan.plan.clone(),
                    name: plain(&plan.name),
                    interval: price.interval.clone(),
                    price: money(&plain(&view.currency), price.amount),
                })
        })
        .collect()
}

/// Format an amount in cents as the existing account screen does.
pub fn money(currency: &str, cents: u64) -> String {
    let sign = match currency.to_ascii_lowercase().as_str() {
        "eur" => "€".to_owned(),
        "usd" => "$".to_owned(),
        "gbp" => "£".to_owned(),
        other => format!("{} ", other.to_ascii_uppercase()),
    };
    if cents.is_multiple_of(100) {
        format!("{sign}{}", cents / 100)
    } else {
        format!("{sign}{}.{:02}", cents / 100, cents % 100)
    }
}
