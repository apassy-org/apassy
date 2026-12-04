//! Credential requests with fields in Decisions › Requests (ADR 0049).
//!
//! An agent names the fields that it expects. The detail shows one input for each field:
//! masked for a secret, with its label and the variable that runs get. Save needs every
//! field.
//!
//! - **A request of this Mac**: Save adds one item with the origin of the request and
//!   needs no owner check (a new item moves no authority), as a paste always did.
//! - **A request of another Mac of the vault** (contract relay-credential-request-v1):
//!   the same form. Save passes the owner check on this Mac, then this Mac signs the
//!   values with its relay key and sends them inside the end-to-end encrypted answer; the
//!   asking Mac checks and saves them. Not Now dismisses it there.
//!
//! The typed values are secret: Debug shows none, and another selection, an answer, a
//! lock, and a drop erase them. No value goes to a log, a notification, or a status line.

use eframe::egui::{self, Label, TextEdit};
use zeroize::Zeroize;

use super::decisions::{self, RequestAnswer};
use super::decisions_bouncer::Mark;
use super::folders::FolderTree;
use super::kit::{self, Font, Tone};
use crate::broker::approvals::PendingRun;
use crate::desktop::DesktopApp;
use crate::desktop::owner_check::OwnerRequest;
use crate::questions::RemoteCredential;
use crate::questions::credential_request::{AnswerValue, CardField, Choice, SecretText};
use crate::vault::SecretValue;
use crate::vault::agent_items::CredentialRequest;
use crate::vault::request_fields::RequestField;

/// The salt of the input of field N: `decision-request-field-N`.
const FIELD_SALT: &str = "decision-request-field";
/// A secret under the floor of a run: its output masking would break.
const TOO_SHORT: &str = "A secret needs at least 4 characters. Nothing was saved.";

/// Whose fields the form holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// A credential request of this Mac, by request ID.
    Local(u64),
    /// A credential request of another Mac, by its number in the questions waiter.
    Remote(u64),
}

/// The values that the owner types for the fields of one request.
#[derive(Default)]
pub(crate) struct Form {
    owner: Option<Owner>,
    values: Vec<String>,
}

impl Form {
    /// Erase every value.
    pub(crate) fn erase(&mut self) {
        for value in &mut self.values {
            value.zeroize();
        }
        self.values.clear();
        self.owner = None;
    }

    /// Keep the values only for the selected request.
    pub(crate) fn keep_only(&mut self, owner: Option<Owner>) {
        if self.owner.is_some() && self.owner != owner {
            self.erase();
        }
    }

    /// The values that the owner typed for `owner` in the native window (ADR 0050).
    pub(crate) fn fill(&mut self, owner: Owner, values: Vec<String>) {
        self.erase();
        self.owner = Some(owner);
        self.values = values;
    }

    /// The `count` values of `owner`; another request starts empty.
    fn values_for(&mut self, owner: Owner, count: usize) -> &mut [String] {
        if self.owner != Some(owner) || self.values.len() != count {
            self.erase();
            self.owner = Some(owner);
            self.values = (0..count).map(|_| String::new()).collect();
        }
        &mut self.values
    }

    /// A secret field of `owner` has a value under the floor of a run
    /// (`MIN_SECRET_BYTES`). A field that is not secret may be short.
    fn short_secret(&self, owner: Owner, fields: &[CardField]) -> bool {
        self.owner == Some(owner)
            && self.values.iter().zip(fields).any(|(value, field)| {
                field.secret && value.trim().len() < crate::vault::request_fields::MIN_SECRET_BYTES
            })
    }

    /// Every field of `owner` has a value.
    fn filled(&self, owner: Owner, count: usize) -> bool {
        self.owner == Some(owner)
            && self.values.len() == count
            && self.values.iter().all(|value| !value.trim().is_empty())
    }
}

impl std::fmt::Debug for Form {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Form")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl Drop for Form {
    fn drop(&mut self) {
        self.erase();
    }
}

/// Forget the undo history of every field input: Cmd+Z never brings a value back.
pub(super) fn forget_fields(ctx: &egui::Context) {
    for index in 0..crate::vault::request_fields::MAX_REQUEST_FIELDS {
        super::forget_secret_field(ctx, &format!("{FIELD_SALT}-{index}"));
    }
}

/// The open credential requests of the other Macs of the vault, the soonest end first.
pub(crate) fn remote_requests(app: &DesktopApp) -> Vec<RemoteCredential> {
    let Some(questions) = &app.owner.questions else {
        return Vec::new();
    };
    let now = unix_now();
    questions
        .view()
        .remote_credentials
        .into_iter()
        .filter(|request| request.expires_at() > now)
        .collect()
}

/// The request of another Mac whose notification key is `key`.
pub(crate) fn remote_by_key(app: &DesktopApp, key: u64) -> Option<u64> {
    remote_requests(app)
        .into_iter()
        .find(|request| crate::desktop::question_alerts::remote_key(request.qid()) == key)
        .map(|request| request.id)
}

/// "Claude Code · shop · from Mac mini".
pub(crate) fn remote_subtitle(request: &RemoteCredential) -> String {
    let card = &request.card.card;
    format!(
        "{} · {} · from {}",
        card.agent.name,
        project_text(&card.project),
        crate::broker::approvals::shown_path(request.asker(), 40)
    )
}

fn project_text(project: &str) -> &str {
    if project.is_empty() {
        "No project"
    } else {
        project
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// One input for each field, in order.
fn field_inputs(ui: &mut egui::Ui, fields: &[CardField], values: &mut [String]) {
    for (index, (field, value)) in fields.iter().zip(values.iter_mut()).enumerate() {
        ui.horizontal(|ui| {
            ui.add_space(2.0);
            ui.label(
                kit::text(&field.name, Font::Callout)
                    .variation(b"wght", 600.0)
                    .color(kit::palette().secondary),
            );
            if let Some(env_name) = &field.env_name {
                ui.add(
                    Label::new(kit::text(env_name, Font::Mono).color(kit::palette().tertiary))
                        .truncate(),
                );
            }
        });
        super::presize(value, super::SECRET_VALUE_CAPACITY);
        let salt = format!("{FIELD_SALT}-{index}");
        let input = if field.secret {
            TextEdit::multiline(value).password(true).desired_rows(1)
        } else {
            TextEdit::singleline(value)
        };
        let response = ui.add(
            input
                .id(super::secret_field_id(&salt))
                .char_limit(super::SECRET_VALUE_CAPACITY / 4)
                .font(egui::TextStyle::Monospace)
                .hint_text(
                    kit::text(
                        if field.secret {
                            "Paste"
                        } else {
                            "Type or paste"
                        },
                        Font::Mono,
                    )
                    .color(kit::palette().tertiary),
                )
                .margin(kit::FIELD_MARGIN)
                .desired_width(f32::INFINITY),
        );
        let label = field.name.clone();
        ui.ctx()
            .accesskit_node_builder(response.id, |node| node.set_label(label));
        super::forget_secret_field(ui.ctx(), &salt);
        ui.add_space(6.0);
    }
}

/// The detail of a request of this Mac with its fields. It returns the answer of the bar;
/// `folder` is where Save puts the item.
pub(super) fn local_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    request: &CredentialRequest,
    fields: &[RequestField],
    tree: &FolderTree,
    folder: &mut Option<String>,
) -> Option<RequestAnswer> {
    let shown: Vec<CardField> = fields.iter().map(CardField::of).collect();
    let owner = Owner::Local(request.id);
    let ready = app.ui.decisions.fields.filled(owner, shown.len());
    let mut answer = None;
    decisions::bottom_bar(ui, ("request-bar", request.id), |ui| {
        decisions::request_bar(ui, ready, &mut answer);
    });
    let mut form = std::mem::take(&mut app.ui.decisions.fields);
    decisions::decision_body(ui, ("request", request.id), |ui| {
        super::shell::banners(app, ui, pending);
        decisions::request_header(ui, request);
        kit::section(ui, None, None, |s| {
            s.labeled(
                "For",
                kit::text(&request.purpose, Font::Body).color(kit::palette().secondary),
            );
            s.row(|ui| decisions::get_it_at(ui, &request.where_to_get));
            s.row(|ui| decisions::saves_to(ui, request.id, tree, folder));
        });
        field_inputs(ui, &shown, form.values_for(owner, shown.len()));
        footnote(ui, &request.agent_name, local_note(app, request.id));
    });
    app.ui.decisions.fields = form;
    answer
}

/// Where else a request of this Mac waits, or why it waits here only.
fn local_note(app: &DesktopApp, id: u64) -> Option<String> {
    let view = app.owner.questions.as_ref()?.view();
    if let Some(why) = view.credential_local_only.get(&id) {
        return Some(why.clone());
    }
    view.credential_posted
        .contains_key(&id)
        .then(|| "Also waits on your other devices.".to_owned())
}

/// What the agent never sees, and where else the request waits.
fn footnote(ui: &mut egui::Ui, agent: &str, note: Option<String>) {
    ui.horizontal(|ui| {
        ui.add_space(6.0);
        kit::paragraph(
            ui,
            format!("{agent} never sees a secret value. The bouncer decides each use."),
            Font::Callout,
            kit::palette().secondary,
        );
    });
    if let Some(note) = note {
        kit::tone_note(ui, note, Tone::Neutral);
    }
}

/// Save the fields of a request of this Mac, or dismiss it. Neither needs the owner
/// check. The values are erased after a save or a dismissal; a failed save keeps them, so
/// the owner can choose another folder.
pub(crate) fn apply_local(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    request: &CredentialRequest,
    fields: &[RequestField],
    answer: RequestAnswer,
    folder: Option<&str>,
) {
    let owner = Owner::Local(request.id);
    match answer {
        RequestAnswer::NotNow => {
            app.ui.decisions.fields.erase();
            forget_fields(ctx);
            let result = app.owner_ui.session.dismiss_credential_request(request.id);
            let _ = app.apply(
                result,
                &format!("Not now. {} gets no {}.", request.agent_name, request.name),
            );
        }
        RequestAnswer::Save => {
            if !app.ui.decisions.fields.filled(owner, fields.len()) {
                app.set_err("Fill every field. Nothing was saved.");
                return;
            }
            let shown: Vec<CardField> = fields.iter().map(CardField::of).collect();
            if app.ui.decisions.fields.short_secret(owner, &shown) {
                app.set_err(TOO_SHORT);
                return;
            }
            let values: Vec<SecretValue> = app
                .ui
                .decisions
                .fields
                .values
                .iter()
                .map(|value| SecretValue::new(value.clone()))
                .collect();
            let result = app
                .owner_ui
                .session
                .save_credential_request_fields(request.id, fields, &values, folder);
            drop(values);
            match result {
                Ok(saved) => {
                    app.ui.decisions.fields.erase();
                    forget_fields(ctx);
                    let names: Vec<&str> = saved
                        .fields
                        .iter()
                        .map(|field| field.env_name.as_str())
                        .collect();
                    app.set_ok(format!(
                        "Saved {} for {}: {}. The bouncer decides each use.",
                        saved.item.title,
                        request.agent_name,
                        names.join(", ")
                    ));
                }
                Err(err) => app.set_err(err.message),
            }
        }
    }
}

/// The detail of a request of another Mac. It returns the answer of the bar.
pub(super) fn remote_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    remote: &RemoteCredential,
) -> Option<RequestAnswer> {
    super::columns::detail_toolbar(ui, |_| {});
    let card = &remote.card.card;
    let owner = Owner::Remote(remote.id);
    let sent = remote.sent.is_some();
    let ready = !sent && app.ui.decisions.fields.filled(owner, card.fields.len());
    let mut answer = None;
    decisions::bottom_bar(ui, ("remote-request-bar", remote.id), |ui| {
        if sent {
            ui.add_enabled_ui(false, |ui| decisions::request_bar(ui, false, &mut None));
        } else {
            decisions::request_bar(ui, ready, &mut answer);
        }
    });
    let mut form = std::mem::take(&mut app.ui.decisions.fields);
    decisions::decision_body(ui, ("remote-request", remote.id), |ui| {
        super::shell::banners(app, ui, pending);
        decisions::detail_header(
            ui,
            &Mark::Agent(card.agent.name.clone()),
            &format!("{} asks for a {}", card.agent.name, card.name),
            |ui| {
                ui.label(
                    kit::text(
                        format!("{} · from {}", project_text(&card.project), remote.asker()),
                        Font::Body,
                    )
                    .color(kit::palette().secondary),
                );
            },
        );
        kit::section(ui, None, None, |s| {
            s.labeled(
                "For",
                kit::text(&card.purpose, Font::Body).color(kit::palette().secondary),
            );
            s.row(|ui| decisions::get_it_at(ui, &card.where_to_get));
        });
        field_inputs(ui, &card.fields, form.values_for(owner, card.fields.len()));
        footnote(ui, &card.agent.name, remote.sent.clone());
    });
    app.ui.decisions.fields = form;
    answer
}

/// The answer of the owner to a request of another Mac: Save opens the owner check of
/// this Mac first; Not Now goes at once.
pub(crate) fn apply_remote(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    remote: &RemoteCredential,
    answer: RequestAnswer,
) {
    match answer {
        RequestAnswer::NotNow => {
            app.ui.decisions.fields.erase();
            forget_fields(ctx);
            app.send_remote_credential(remote.id, Choice::Dismiss, None);
        }
        RequestAnswer::Save => {
            if !app
                .ui
                .decisions
                .fields
                .filled(Owner::Remote(remote.id), remote.card.card.fields.len())
            {
                app.set_err("Fill every field. Nothing was sent.");
                return;
            }
            if app
                .ui
                .decisions
                .fields
                .short_secret(Owner::Remote(remote.id), &remote.card.card.fields)
            {
                app.set_err(TOO_SHORT);
                return;
            }
            let Some(questions) = &app.owner.questions else {
                app.set_err("Questions through the relay are not running. Nothing was sent.");
                return;
            };
            match questions.credential_answering(remote.id) {
                Ok(answering) => app.ask_owner(
                    OwnerRequest::SaveRemoteCredential {
                        remote_id: remote.id,
                        action: answering.owner_action(),
                    },
                    Some(ctx),
                ),
                Err(error) => app.set_err(error.message()),
            }
        }
    }
}

impl DesktopApp {
    /// Send the answer to the credential request `remote_id` of another Mac on a thread of
    /// its own. A save takes the typed values out of the form (they are erased here) and
    /// needs `proof`; a dismissal needs none.
    pub(crate) fn send_remote_credential(
        &mut self,
        remote_id: u64,
        choice: Choice,
        proof: Option<crate::broker::approvals::OwnerProof>,
    ) {
        let Some(questions) = &self.owner.questions else {
            self.set_err("Questions through the relay are not running. Nothing was sent.");
            return;
        };
        let answering = match questions.credential_answering(remote_id) {
            Ok(answering) => answering,
            Err(error) => {
                self.set_err(error.message());
                return;
            }
        };
        let mut values = Vec::new();
        if choice == Choice::Save {
            let form = &mut self.ui.decisions.fields;
            let fields = &answering.request().card.card.fields;
            if !form.filled(Owner::Remote(remote_id), fields.len()) {
                form.erase();
                self.set_err("The values were erased. Fill the fields again.");
                return;
            }
            for (field, typed) in fields.iter().zip(form.values.iter_mut()) {
                let value = SecretText::new(typed.trim().to_owned());
                typed.zeroize();
                values.push(AnswerValue {
                    name: field.name.clone(),
                    value,
                });
            }
            form.erase();
        }
        self.spawn_credential_answer(move || answering.send(choice, values, proof));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Save needs a value in every field; another request, or none, erases the values.
    #[test]
    fn the_form_needs_every_field_and_keeps_values_for_one_request() {
        let mut form = Form::default();
        let one = Owner::Local(1);
        let values = form.values_for(one, 2);
        values[0].push_str("synthetic-id");
        assert!(!form.filled(one, 2), "the second field is empty");
        form.values_for(one, 2)[1].push_str("  ");
        assert!(!form.filled(one, 2), "whitespace is no value");
        form.values_for(one, 2)[1].push_str("FAKE-form-canary-1");
        assert!(form.filled(one, 2));
        assert!(!form.filled(Owner::Remote(1), 2), "another owner");
        assert!(!format!("{form:?}").contains("FAKE-form-canary-1"));
        form.keep_only(Some(one));
        assert!(form.filled(one, 2), "the same request keeps its values");
        form.keep_only(Some(Owner::Remote(1)));
        assert!(!form.filled(one, 2));
        assert!(form.values.is_empty(), "erased");
        let values = form.values_for(Owner::Remote(2), 1);
        values[0].push_str("FAKE-form-canary-2");
        form.keep_only(None);
        assert!(form.values.is_empty() && form.owner.is_none());
    }

    /// A secret under four bytes is refused; a short value that is not secret is not.
    #[test]
    fn a_short_secret_is_refused_and_a_short_plain_value_is_not() {
        use crate::agent::wire::RequestFieldKind;
        let field = |name: &str, secret: bool| CardField {
            name: name.to_owned(),
            env_name: None,
            secret,
            kind: if secret {
                RequestFieldKind::Secret
            } else {
                RequestFieldKind::Text
            },
        };
        let fields = [field("Port", false), field("Password", true)];
        let mut form = Form::default();
        let owner = Owner::Local(3);
        let values = form.values_for(owner, 2);
        values[0].push_str("587");
        values[1].push_str(" abc ");
        assert!(form.short_secret(owner, &fields));
        form.values_for(owner, 2)[1].push('d');
        assert!(!form.short_secret(owner, &fields), "abc d is five bytes");
    }
}
