//! The contents of a file: the one value that may be longer than an ordinary field.
//!
//! The apps store a file (design R9) as an item of the kind Custom. The plain field
//! `service` holds the marker `File`, and the secret field `file_data` holds the contents
//! as standard Base64. The vault keeps them in `item_field` like each other value, so the
//! encryption, sync, backup, and transfer have nothing to learn.
//!
//! The exception is as narrow as the marker. A longer value passes only when it is that
//! field of such an item, is secret, and is the canonical Base64 of at most
//! [`MAX_FILE_BYTES`]. Each other field keeps [`MAX_FIELD_VALUE_BYTES`], and everything
//! except the contents keeps [`super::MAX_PAYLOAD_BYTES`]. A shorter value needs no
//! exception, so an item that only looks like a file keeps the rules that it always had.
//!
//! The check reads the text in place. It makes no decoded copy of the contents.
//!
//! The files of one vault also have a budget together ([`check_file_budget`]), because
//! sync sends the whole vault as one copy of at most 64 MiB. Only a write of the owner
//! that adds contents is checked. A merge never is: a refused merge would stop the sync
//! of the vault, which is the failure that the budget prevents.

use rusqlite::Connection;

use super::{
    Field, ItemDraft, MAX_FIELD_VALUE_BYTES, VaultErrorKind, VaultResult, err, find_field,
    kind_as_str,
};
use crate::contracts::CredentialKind;

/// The largest file, in decoded bytes: 2 MiB.
const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
/// The Base64 length of [`MAX_FILE_BYTES`].
const MAX_ENCODED_BYTES: usize = MAX_FILE_BYTES.div_ceil(3) * 4;
/// The contents of all files of a vault together, in stored Base64 bytes: 24 MiB. Two
/// devices that each fill it before they sync still merge into a copy below 64 MiB, with
/// about 15 MiB for everything else.
const MAX_VAULT_FILE_BYTES: u64 = 24 * 1024 * 1024;

/// The stored names of the format, as in `R9Template.swift`. Never translated.
const MARKER_FIELD: &str = "service";
const MARKER: &str = "File";
const CONTENTS_FIELD: &str = "file_data";

/// The item and the stored size of the contents of each file, archived items and conflict
/// copies too. `octet_length` of a column takes the size from the header of the row, so
/// SQLite does not read the pages of the contents.
const STORED_FILES_SQL: &str = "SELECT contents.item_id, octet_length(contents.value)
     FROM item JOIN item_field AS contents ON contents.item_id = item.id
     WHERE item.kind = ?1 AND contents.name = ?2 AND contents.secret = 1
         AND EXISTS (SELECT 1 FROM item_field AS marker
             WHERE marker.item_id = item.id AND marker.name = ?3 AND marker.secret = 0
                 AND marker.value = ?4)";

/// Refuse a write of the owner that takes the files of the vault over
/// [`MAX_VAULT_FILE_BYTES`], with `InvalidInput`. `replacing` is the item that the draft
/// replaces, with its old fields still stored. Contents that do not grow always pass, so
/// the owner can edit and shrink the files of a vault that a merge took over the budget.
///
/// Call it in the write transaction, after the draft is validated and before the first
/// change of the rows.
pub(in crate::vault) fn check_file_budget(
    conn: &Connection,
    draft: &ItemDraft,
    replacing: Option<i64>,
) -> VaultResult<()> {
    let storage = |_| err(VaultErrorKind::Storage);
    let Some(contents) = marked_contents(draft.kind, &draft.fields) else {
        return Ok(());
    };
    let new = u64::try_from(contents.value.expose().len()).unwrap_or(u64::MAX);
    let (mut previous, mut others) = (0u64, 0u64);
    let mut stmt = conn.prepare(STORED_FILES_SQL).map_err(storage)?;
    let mut rows = stmt
        .query((
            kind_as_str(CredentialKind::Custom),
            CONTENTS_FIELD,
            MARKER_FIELD,
            MARKER,
        ))
        .map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let item: i64 = row.get(0).map_err(storage)?;
        let size: i64 = row.get(1).map_err(storage)?;
        let size = u64::try_from(size).map_err(|_| err(VaultErrorKind::Storage))?;
        let sum = if replacing == Some(item) {
            &mut previous
        } else {
            &mut others
        };
        *sum = sum.saturating_add(size);
    }
    if new <= previous || others.saturating_add(new) <= MAX_VAULT_FILE_BYTES {
        Ok(())
    } else {
        Err(err(VaultErrorKind::InvalidInput))
    }
}

/// The contents of a draft with the marker of a file, of any length.
fn marked_contents(kind: CredentialKind, fields: &[Field]) -> Option<&Field> {
    if kind != CredentialKind::Custom {
        return None;
    }
    find_field(fields, MARKER_FIELD)
        .filter(|marker| !marker.secret && marker.value.expose() == MARKER)?;
    find_field(fields, CONTENTS_FIELD).filter(|contents| contents.secret)
}

/// The field of a draft that may be longer than [`MAX_FIELD_VALUE_BYTES`]: the contents
/// of a file. `None` for each other draft, and for contents that fit an ordinary field.
/// The caller refuses repeated field names. `kept` are the stored passkey fields: a file
/// has none.
pub(super) fn long_contents<'a>(
    kind: CredentialKind,
    fields: &'a [Field],
    kept: &[Field],
) -> Option<&'a Field> {
    if !kept.is_empty() {
        return None;
    }
    marked_contents(kind, fields).filter(|contents| {
        let text = contents.value.expose();
        text.len() > MAX_FIELD_VALUE_BYTES
            && text.len() <= MAX_ENCODED_BYTES
            && decoded_len(text).is_some_and(|len| len <= MAX_FILE_BYTES)
    })
}

/// The decoded length of canonical standard Base64 with padding. `None` for any other
/// text: another alphabet, a line break, wrong padding, or bits after the last byte.
fn decoded_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|byte| **byte == b'=').count();
    // The bits of the last digit that belong to no byte.
    let spare = match padding {
        0 => 0,
        1 => 0b11,
        2 => 0b1111,
        _ => return None,
    };
    let mut last = 0;
    for byte in &bytes[..bytes.len() - padding] {
        last = digit(*byte)?;
    }
    (last & spare == 0).then_some(bytes.len() / 4 * 3 - padding)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
