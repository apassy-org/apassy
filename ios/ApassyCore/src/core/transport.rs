//! The one transport of the questions, the feed, the access requests, and relay sync
//! (ADR 0037 stage 7, plan s7 unit I2; ios-core-v1 section 5.15; contracts
//! connect-tunnel-v1 section 3.3 and node-pairing-v1 section 7a).
//!
//! Every relay call of the core goes through `apassy::sync`'s relay client to a relay
//! address. The transport gives those addresses their second route, the dial through
//! Connect with the account of this iPhone: the questions, the feed, and the access requests
//! (their members, `Transport::member`), the joins (`Transport::dialer`), and relay sync
//! (`Transport::config`) all take it here, so one route order and one state hold for all of
//! them. The dial itself, its order, its states, and its pipe are `apassy::connect::dial`,
//! which a second Mac uses too.

use apassy::connect::ConnectError;
pub use apassy::connect::dial::{DialAccount, DialState, Timing, Transport};

use super::connect::Accounts;

/// Only the account's own Connect origin gets its token.
impl DialAccount for Accounts {
    fn with_dial_token(
        &self,
        call: &mut dyn FnMut(&str, &str) -> Result<(), ConnectError>,
    ) -> Result<Option<()>, ConnectError> {
        self.with_token(|client, token| call(client.origin(), token))
    }
}
