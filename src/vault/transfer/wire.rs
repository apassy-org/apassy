//! The JSON of a transfer for the bridges of the native apps
//! (`docs/contracts/vault-transfer.md`). Each function gives the bare value: the envelope,
//! the requests, and the owner check are the work of the bridge.
//!
//! No value here holds a field value, notes, or `Debug` text. Every struct is taken apart
//! and every enum is matched in full, so a new part of the engine does not compile until
//! someone decides what the owner sees.

use serde_json::{Value, json};

use super::{
    AccessChange, Notice, Party, PartyAccess, PartyKind, Refusal, Side, TransferError,
    TransferOutcome, TransferPlan, TransferPreview, Transferred,
};
use crate::vault::types::{FieldSummary, VaultErrorKind};

/// What the owner sees, with the digest that the owner check binds.
pub fn preview(plan: &TransferPlan) -> Value {
    let TransferPreview {
        title,
        kind,
        revision,
        fields,
        has_passkey,
        archived,
        always_ask,
        folder,
        folder_path,
        access,
        notices,
        finishes_earlier,
    } = plan.preview();
    let AccessChange {
        gains,
        keeps,
        loses,
    } = access;
    json!({
        "digest": plan.digest(),
        "item_id": plan.request.item_id,
        "title": title,
        "kind": kind,
        "revision": revision,
        "fields": fields.iter().map(field).collect::<Vec<_>>(),
        "has_passkey": has_passkey,
        "archived": archived,
        "always_ask": always_ask,
        "folder": folder,
        "folder_path": folder_path,
        "access": {
            "gains": parties(gains),
            "keeps": parties(keeps),
            "loses": parties(loses),
        },
        "warnings": notices.iter().map(warning).collect::<Vec<_>>(),
        "finishes_earlier": finishes_earlier,
    })
}

/// Where the credential is after a commit.
pub fn outcome(outcome: &TransferOutcome) -> Value {
    let (state, Transferred { item_id, uuid }) = match outcome {
        TransferOutcome::Moved(copy) => ("moved", copy),
        TransferOutcome::SourceRemains(copy) => ("source_remains", copy),
    };
    json!({ "state": state, "item_id": item_id, "uuid": uuid })
}

/// Why nothing was moved, or `unconfirmed`. The message is a fixed text.
pub fn failure(error: &TransferError) -> Value {
    let mut value = match error {
        TransferError::Locked(at) => json!({ "code": "locked", "side": side(*at) }),
        TransferError::SameVault => json!({ "code": "same_vault" }),
        TransferError::FolderGone => json!({ "code": "folder_gone" }),
        TransferError::Audience(at) => json!({ "code": "audience", "side": side(*at) }),
        TransferError::Refused(refusals) => json!({
            "code": "refused",
            "refusals": refusals.iter().map(refusal).collect::<Vec<_>>(),
        }),
        TransferError::Changed => json!({ "code": "changed" }),
        TransferError::Unconfirmed => json!({ "code": "unconfirmed" }),
        TransferError::Vault(error) => json!({
            "code": "vault",
            "vault_error": vault_error(error.kind()),
        }),
    };
    value["message"] = Value::String(error.to_string());
    value
}

fn field(field: &FieldSummary) -> Value {
    let FieldSummary { name, secret } = field;
    json!({ "name": name, "secret": secret })
}

fn parties(parties: &[Party]) -> Vec<Value> {
    parties.iter().map(party).collect()
}

fn party(party: &Party) -> Value {
    let Party {
        kind,
        id,
        name,
        access,
    } = party;
    let kind = match kind {
        PartyKind::Person => "person",
        PartyKind::Device => "device",
        PartyKind::ApprovalDevice => "approval_device",
        PartyKind::Agent => "agent",
    };
    let access = match access {
        PartyAccess::ReadsVault => "reads_vault",
        PartyAccess::MayJoin => "may_join",
        PartyAccess::AnswersRequests => "answers_requests",
        PartyAccess::BouncerDecides => "bouncer_decides",
        PartyAccess::AlwaysAsk => "always_ask",
        PartyAccess::Archived => "archived",
    };
    json!({ "kind": kind, "id": id, "name": name, "access": access })
}

fn warning(notice: &Notice) -> Value {
    match notice {
        Notice::SameTitle(count) => json!({ "code": "same_title", "count": count }),
        Notice::FolderLink { name, expires_at } => {
            json!({ "code": "folder_link", "name": name, "expires_at": expires_at })
        }
        Notice::SharesEnd(vaults) => json!({ "code": "shares_end", "vaults": vaults }),
        Notice::PreviousValueLost { field } => {
            json!({ "code": "previous_value_lost", "field": field })
        }
    }
}

fn refusal(refusal: &Refusal) -> Value {
    match refusal {
        Refusal::UnsupportedRecord => json!({ "code": "unsupported_record" }),
        Refusal::UnreadablePasskey => json!({ "code": "unreadable_passkey" }),
        Refusal::Mirror => json!({ "code": "mirror" }),
        Refusal::MemberKey => json!({ "code": "member_key" }),
        Refusal::HasMemberKeys => json!({ "code": "has_member_keys" }),
        Refusal::NeedsReview => json!({ "code": "needs_review" }),
        Refusal::ConflictCopy => json!({ "code": "conflict_copy" }),
        Refusal::HasConflictCopies => json!({ "code": "has_conflict_copies" }),
        Refusal::PublicLinks(names) => json!({ "code": "public_links", "names": names }),
        Refusal::VariableTaken(name) => json!({ "code": "variable_taken", "name": name }),
        Refusal::PasskeyTaken { title } => json!({ "code": "passkey_taken", "title": title }),
        Refusal::CopyDiffers => json!({ "code": "copy_differs" }),
        Refusal::FilesFull => json!({ "code": "files_full" }),
    }
}

fn side(side: Side) -> &'static str {
    match side {
        Side::Source => "source",
        Side::Destination => "destination",
    }
}

fn vault_error(kind: VaultErrorKind) -> &'static str {
    match kind {
        VaultErrorKind::Locked => "locked",
        VaultErrorKind::AlreadyExists => "already_exists",
        VaultErrorKind::NotFound => "not_found",
        VaultErrorKind::Conflict => "conflict",
        VaultErrorKind::InvalidInput => "invalid_input",
        VaultErrorKind::WrongKeyOrCorrupt => "wrong_key_or_corrupt",
        VaultErrorKind::UnsupportedSchema => "unsupported_schema",
        VaultErrorKind::Busy => "busy",
        VaultErrorKind::Io => "io",
        VaultErrorKind::Storage => "storage",
        VaultErrorKind::Expired => "expired",
        VaultErrorKind::Damaged => "damaged",
        VaultErrorKind::OtherVault => "other_vault",
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
