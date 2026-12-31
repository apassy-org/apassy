//! Questions of the broker through the relay (ADR 0025 §3e, stage 5 plan section A,
//! contract `docs/contracts/relay-questions-v1.md`).
//!
//! A run that waits for the owner is a question. With "Send questions through the relay"
//! on (a relay membership with the purpose `questions`, `crate::relay::membership`), this
//! Mac also seals each question with the question key of the vault and posts it to the
//! relay, which routes it to the other devices of the vault. Their answers come back
//! sealed and signed with a key of the `trusted_device` table; the first valid one takes
//! effect through the approval queue, as an answer on the card does. The relay sees the
//! routing only: no command, no credential name, no value.
//!
//! - [`envelope`]: the card, the answer, and the settle; the AAD, ChaCha20-Poly1305, and
//!   the answer string.
//! - [`client`]: the relay endpoints of the contract (section 10), and the device links
//!   of a notifications-only team ("Add an iPhone…").
//! - [`answer`]: the answering device (section 13).
//! - [`device_link`]: the answer key of an iPhone in its device link, for the row that
//!   the confirming Mac writes.
//! - [`effect`]: what a run does and who wrote its purpose, for the headline of a card.
//! - [`feed`]: the feed of the agents of this Mac for the other devices of the vault, and
//!   the actions that come back from an iPhone (contract relay-feed-v1).
//! - [`feed_reader`]: the reader of the feeds of the other Macs of the vault (relay-feed-v1
//!   section 7.4, a Mac as a reader).
//! - [`worker`]: the asker, a waiter of its own next to the sync waiter (section 12), and
//!   the lister of the questions of the other devices (section 13).
//! - [`credential_request`]: the credential requests of agents (ADR 0049, contract
//!   relay-credential-request-v1): the card, the answer with the values, and the settle;
//!   `credential_worker` posts them and applies the answers on the asking Mac.
//! - [`declaration_request`]: the declaration requests of agents (ADR 0053, contract
//!   relay-declaration-request-v1); `declaration_worker` posts them and applies the answers.
//! - [`connect`]: the connect requests of remote agents as connect cards (card v2, section
//!   7.4) for the iPhones, and their checked answers for the node (section 12.7).
//!
//! The local card and the local-network companion (companion-v1, digest v1) stay as
//! they are.

pub mod access_request;
mod access_worker;
pub mod answer;
pub mod client;
pub mod connect;
pub mod credential_request;
mod credential_worker;
pub mod declaration_request;
mod declaration_worker;
pub mod device_link;
pub mod effect;
pub mod envelope;
pub mod feed;
pub mod feed_reader;
pub mod worker;

pub use answer::{
    AnswerError, OpenedQuestion, PreparedAnswer, Unreadable, answer_from_mac, local_action,
    open_question, open_settle, prepare_answer, remote_owner_action, seal_answer, send_answer,
};
pub use client::{
    AnswerList, AnswerReceipt, AnswerRecord, FeedActionList, FeedActionPosted, FeedActionRecord,
    FeedActionStatus, FeedList, FeedReceipt, FeedRecord, Posted, QuestionList, QuestionRecord,
    QuestionsClient, QuestionsError, TeamDevice,
};
pub use connect::{
    ConnectAnswer, ConnectAnswerHandler, ConnectApplied, ConnectAuthority, ConnectDecision,
    ConnectEnd, ConnectPostError, PendingConnectCard,
};
pub use envelope::{
    AnswerBody, Card, CardConnect, Choice, ConnectCard, ConnectChoice, RemoteEnvironment, Sealed,
    SettleBody,
};
pub use feed_reader::{OtherFeed, OtherMac};
pub use worker::{
    CredentialAnswering, QUESTION_WAIT, QuestionsConfig, QuestionsView, QuestionsWorker,
    RemoteAnswered, RemoteAnswering, RemoteCredential, RemoteQuestion, RemoteRefused,
    SENT_CREDENTIAL,
};
