use std::sync::Mutex;

use apassy::host::Host;

use super::{Error, Reply, Result};

stateless_domain!();

pub(super) const OPS: &[&str] = &[
    "account",
    "account_create",
    "account_join",
    "account_recover",
    "account_secret",
    "account_recovery_seen",
    "account_sign_in",
    "account_refresh",
    "account_plans",
    "account_checkout",
    "account_portal",
    "account_link",
    "account_link_confirm",
    "account_link_refuse",
    "account_device_remove",
    "account_sign_out",
    "account_new_code",
    "account_delete",
    "account_forget",
    "account_cancel",
];

pub(super) fn call(_state: &State, _host: &Mutex<Host>, _op: &str, _input: &str) -> Result<Reply> {
    Err(Error::new(
        "unavailable",
        "Account operations are unavailable.",
    ))
}
