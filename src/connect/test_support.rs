//! Connect fixtures shared by the library's account and desktop unit tests.

use crate::connect as connect_api;
use crate::sync as relay_api;

#[path = "../../tests/common/fake_connect.rs"]
pub(crate) mod fake_connect;
