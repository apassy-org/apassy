//! Screenshots of the desktop app: the tour of each view for UI work, and the images of
//! the README and the site (scripts/screenshots.sh).
//!
//! `screenshots seed HOME`: make `HOME/Library/Application Support/Apassy/vault.db`
//! with synthetic data that looks like the approved mockup
//! (docs/design/app-v2-mockup.html): folders, credentials with provider tiles, agents,
//! agent uses, a remembered answer, exceptions, a credential request, and a suggestion.
//! Each value is fake.
//! The script uses a scratch HOME, never the owner's.
//!
//! `screenshots run`: open the real window for the vault of `$HOME`, type the
//! passphrase through the input hook of eframe, and walk the views. Before each view
//! it prints `SHOT <name>` and waits until the file `<name>.done` exists in the
//! current directory. The script then captures the window. No window input comes
//! from macOS, so the tour needs no Accessibility permission.
//!
//! After the unlock, the tour sends one run of an agent to the broker of the app (the
//! token is in `HOME/tour-agent-token`), so Decisions has a question that waits.
//!
//! `APASSY_TOUR_RELAY=on` (or `old`) with `run`: the synthetic relay scene. Before the
//! window opens, the vault of `$HOME` gets a questions team on the fake relay of the
//! tests (`tests/common/fake_relay.rs`, in this process on 127.0.0.1, never the network)
//! and one linked iPhone, so Settings > Devices > Relay shows the questions on and "Show
//! agents on the iPhone". With `old` the relay has no feed routes (a relay before
//! relay-feed-v1), and the row shows the problem of the feed under it. The tour then
//! shows only that group: `settings-devices-relay` or `settings-devices-relay-old`.

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use apassy::broker::action_kind::ActionKind;
use apassy::contracts::CredentialKind;
use apassy::desktop::{DesktopApp, native_options};
use apassy::vault::agent_items::{CorrectionKind, NewCredentialRequest};
use apassy::vault::answers::ProjectRef;
use apassy::vault::exceptions::ExceptionKind;
use apassy::vault::usage::{InteractionKind, NewItemUse, UseDecidedBy, UseOutcome};
use apassy::vault::{
    ActivityDecision, DecidedBy, DecisionEntry, Declaration, Environment, ExecMode, Field,
    GrantPlace, ItemDraft, LoggedDecision, NewActivity, RequestSource, Reversibility, RiskLevel,
    Scope, SecretValue, Vault,
};
use eframe::egui;

/// The test fakes read the app's Connect and sync modules under these names.
use apassy::connect as connect_api;
use apassy::sync as relay_api;
#[path = "../tests/common/fake_connect.rs"]
mod fake_connect;
#[path = "../tests/common/fake_relay.rs"]
mod fake_relay;
#[path = "screenshots/scenes.rs"]
mod scenes;

const PASS: &str = "screenshots-demo-passphrase";
/// The file in the scratch HOME with the token of the agent that asks in the tour.
const TOKEN_FILE: &str = "tour-agent-token";
/// The file in the scratch HOME with the ID of the item that the agent asks for.
const ASK_ITEM_FILE: &str = "tour-ask-item";
/// The token of the second agent of the tour (Codex), whose flagged run waits too.
const FLAGGED_TOKEN_FILE: &str = "tour-flagged-token";
/// The ID of the item of that flagged run.
const FLAGGED_ITEM_FILE: &str = "tour-flagged-item";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, home] if cmd == "seed" => seed(Path::new(home)),
        [cmd, home] if cmd == "seed-empty" => seed_empty(Path::new(home)),
        [cmd] if cmd == "run" => run(),
        // The scenes of scripts/screenshots-linux.sh, one per line.
        [cmd] if cmd == "scenes" => {
            println!("linux");
            for scene in scenes::SCENES {
                println!("{scene}");
            }
        }
        // NSArgumentDomain changes only this tour process, never the owner's
        // global appearance preference. The product kit remains light-only.
        [cmd, flag, appearance]
            if cmd == "run"
                && flag == "-AppleInterfaceStyle"
                && ["Light", "Dark"].contains(&appearance.as_str()) =>
        {
            run()
        }
        [] => {
            eprintln!(
                "usage: screenshots seed HOME | screenshots seed-empty HOME | screenshots run | screenshots COMMAND…"
            );
            std::process::exit(2);
        }
        // Each other command goes to the owner command line, as in the app binary. The
        // token sheet of the tour names this program, so `setup` works from it.
        _ => std::process::exit(apassy::cli::run(args)),
    }
}

// ---------------------------------------------------------------- seed

fn field(name: &str, value: &str, secret: bool) -> Field {
    Field {
        name: name.to_owned(),
        value: SecretValue::new(value.to_owned()),
        secret,
    }
}

fn declaration(project: &str, env: &str, risk: &str, scope: &str, undo: &str) -> Declaration {
    Declaration {
        project: project.to_owned(),
        environment: Environment::parse(env).expect("environment"),
        risk: RiskLevel::parse(risk).expect("risk"),
        scope: Scope::parse(scope).expect("scope"),
        reversibility: Reversibility::parse(undo).expect("reversibility"),
    }
}

/// The data directory in `home`, empty, with the settings that keep the tour offline.
/// On Linux, scripts/screenshots-linux.sh sets `XDG_DATA_HOME` to `home/.local/share`.
fn data_dir(home: &Path) -> PathBuf {
    let data = if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Apassy")
    } else {
        home.join(".local/share/apassy")
    };
    let path = data.join("vault.db");
    assert!(
        !path.exists(),
        "{} exists. Use an empty scratch HOME.",
        path.display()
    );
    std::fs::create_dir_all(&data).expect("data dir");
    set_owner_only(&data);
    // The tour must not ask the update server: the updater reads this file at start
    // (ADR 0015).
    std::fs::write(
        data.join("update.json"),
        r#"{"auto_check": false, "auto_install": false}"#,
    )
    .expect("update settings");
    // Optional isolated model endpoint for a live readiness/status screenshot.
    if let Ok(url) = std::env::var("APASSY_TOUR_BOUNCER_URL") {
        assert!(
            url.starts_with("http://127.0.0.1:"),
            "tour model must be loopback"
        );
        std::fs::write(
            data.join("bouncer.json"),
            serde_json::json!({
                "start":"external", "idle_minutes":30, "url":url
            })
            .to_string(),
        )
        .expect("scratch bouncer settings");
    }
    data
}

/// A vault with no credential and no agent: the first steps.
fn seed_empty(home: &Path) {
    let path = data_dir(home).join("vault.db");
    let mut v = Vault::create(&path, PASS).expect("create");
    v.unlock(PASS).expect("unlock");
    v.lock().expect("lock");
    println!("seeded an empty vault {}", path.display());
}

/// A credential with one synthetic secret field, for the vaults of the scenes.
fn item_draft(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![field("token", &format!("SYNTH-{title}"), true)],
    }
}

/// One credential of the seed.
struct Seed {
    title: &'static str,
    kind: CredentialKind,
    folder: &'static str,
    /// `development`, `production`, or empty for no declaration.
    env: &'static str,
    /// The variable of the secret field, or empty.
    variable: &'static str,
    fields: Vec<Field>,
}

/// One use of the seed: the agent, its name, the credential, the project, the action,
/// the command, the outcome, who decided, and the device of the owner's answer.
type SeedUse = (
    u64,
    &'static str,
    &'static str,
    &'static str,
    ActionKind,
    &'static str,
    UseOutcome,
    UseDecidedBy,
    &'static str,
);

/// One kind of automatic decision of the seed: the agent, its name, the credential, the
/// project, the command, and what decided.
type SeedAutomatic = (
    u64,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    DecidedBy,
);

fn seed(home: &Path) {
    let data = data_dir(home);
    let path = data.join("vault.db");
    let mut v = Vault::create(&path, PASS).expect("create");
    v.unlock(PASS).expect("unlock");

    // Folders as in the mockup: Work › Acme, Work › Apassy, Side projects, Infra, Home.
    let work = v.create_folder(None, "Work").expect("folder").uuid;
    let acme = v.create_folder(Some(&work), "Acme").expect("folder").uuid;
    let apassy = v.create_folder(Some(&work), "Apassy").expect("folder").uuid;
    let side = v.create_folder(None, "Side projects").expect("folder").uuid;
    let infra = v.create_folder(None, "Infra").expect("folder").uuid;
    let home_folder = v.create_folder(None, "Home").expect("folder").uuid;
    let folder_of = |name: &str| match name {
        "acme" => Some(acme.clone()),
        "apassy" => Some(apassy.clone()),
        "side" => Some(side.clone()),
        "infra" => Some(infra.clone()),
        "home" => Some(home_folder.clone()),
        _ => None,
    };

    use CredentialKind::{ApiKey, Custom, Database, Login, SshKey};
    let seeds = vec![
        Seed {
            title: "Anthropic API",
            kind: ApiKey,
            folder: "apassy",
            env: "development",
            variable: "ANTHROPIC_API_KEY",
            fields: vec![
                field("token", "demo-anthropic-key-not-real", true),
                field("host", "api.anthropic.com", false),
            ],
        },
        Seed {
            title: "GitHub deploy bot",
            kind: ApiKey,
            folder: "apassy",
            env: "development",
            variable: "GITHUB_TOKEN",
            fields: vec![
                field("token", "demo-github-token-not-real", true),
                field("host", "api.github.com", false),
            ],
        },
        Seed {
            title: "Stripe live",
            kind: ApiKey,
            folder: "acme",
            env: "production",
            variable: "STRIPE_SECRET_KEY",
            fields: vec![
                field("token", "demo-stripe-live-key-not-real", true),
                field("host", "api.stripe.com", false),
            ],
        },
        Seed {
            title: "Stripe test",
            kind: ApiKey,
            folder: "acme",
            env: "development",
            variable: "STRIPE_TEST_KEY",
            fields: vec![
                field("token", "demo-stripe-test-key-not-real", true),
                field("host", "api.stripe.com", false),
            ],
        },
        Seed {
            title: "Billing database",
            kind: Database,
            folder: "acme",
            env: "production",
            variable: "DATABASE_PASSWORD",
            fields: vec![
                field("host", "db.acme.internal", false),
                field("database", "billing", false),
                field("username", "billing_rw", false),
                field("password", "demo-billing-password-not-real", true),
            ],
        },
        Seed {
            title: "Cloudflare Workers",
            kind: ApiKey,
            folder: "infra",
            env: "development",
            variable: "CLOUDFLARE_API_TOKEN",
            fields: vec![
                field("token", "demo-cloudflare-token-not-real", true),
                field("host", "api.cloudflare.com", false),
            ],
        },
        Seed {
            title: "Fly.io",
            kind: Login,
            folder: "infra",
            env: "",
            variable: "",
            fields: vec![
                field("username", "alex@example.com", false),
                field("password", "demo-fly-password-not-real", true),
            ],
        },
        Seed {
            title: "OpenAI API",
            kind: ApiKey,
            folder: "side",
            env: "",
            variable: "OPENAI_API_KEY",
            fields: vec![
                field("token", "demo-openai-key-not-real", true),
                field("host", "api.openai.com", false),
            ],
        },
        Seed {
            title: "Build server",
            kind: SshKey,
            folder: "infra",
            env: "",
            variable: "",
            fields: vec![field("private_key", "demo-ssh-private-key-not-real", true)],
        },
        Seed {
            title: "Netflix",
            kind: Login,
            folder: "home",
            env: "",
            variable: "",
            fields: vec![
                field("username", "family@example.com", false),
                field("password", "demo-netflix-password-not-real", true),
            ],
        },
        Seed {
            title: "Home Wi-Fi",
            kind: Custom,
            folder: "home",
            env: "",
            variable: "",
            fields: vec![field("password", "demo-wifi-password-not-real", true)],
        },
    ];
    let mut ids = std::collections::BTreeMap::new();
    for seed in seeds {
        let secret = seed
            .fields
            .iter()
            .find(|field| field.secret)
            .map(|field| field.name.clone())
            .expect("a secret field");
        let id = v
            .add(ItemDraft {
                title: seed.title.to_owned(),
                kind: seed.kind,
                notes: String::new(),
                tags: Vec::new(),
                fields: seed.fields,
            })
            .expect("add")
            .id;
        v.set_item_folder(id, folder_of(seed.folder).as_deref())
            .expect("folder");
        let project = match seed.folder {
            "acme" => "acme-billing",
            "apassy" => "apassy",
            "side" => "newsletter",
            _ => "infra",
        };
        match seed.env {
            "production" => v
                .set_declaration(
                    id,
                    &declaration(project, "production", "high", "read-write", "partial"),
                )
                .expect("declaration"),
            "development" => v
                .set_declaration(
                    id,
                    &declaration(project, "development", "low", "read-write", "reversible"),
                )
                .expect("declaration"),
            _ => {}
        }
        if !seed.variable.is_empty() {
            v.set_env_binding(id, seed.variable, &secret)
                .expect("env binding");
        }
        ids.insert(seed.title, id);
    }
    let id = |title: &str| ids[title];
    // ADR 0047 §2: the live Stripe key is also in Infra, so its detail names both folders.
    v.add_item_to_folder(id("Stripe live"), &infra)
        .expect("second folder");

    // Agents as in the mockup. Claude Code asks in the tour.
    let (claude, token) = v.register_agent("Claude Code").expect("agent");
    let (codex, codex_token) = v.register_agent("Codex").expect("agent");
    let (t3, _) = v.register_agent("T3 Code").expect("agent");
    let (ci, _) = v.register_agent("CI on GitHub").expect("agent");
    let (claude, codex, t3, ci) = (claude.id, codex.id, t3.id, ci.id);
    // Connected in the app, an agent sees the name of each credential.
    for agent in [claude, codex, t3, ci] {
        v.set_agent_sees_all(agent, true).expect("sees all");
    }
    v.set_agent_note(ci, "CI agent for Acme. Only the Stripe test key.")
        .expect("note");
    std::fs::write(home.join(TOKEN_FILE), token.expose()).expect("token file");
    std::fs::write(home.join(ASK_ITEM_FILE), id("Stripe live").to_string()).expect("item file");
    std::fs::write(home.join(FLAGGED_TOKEN_FILE), codex_token.expose()).expect("token file");
    std::fs::write(
        home.join(FLAGGED_ITEM_FILE),
        id("GitHub deploy bot").to_string(),
    )
    .expect("item file");
    set_file_owner_only(&home.join(FLAGGED_TOKEN_FILE));
    set_file_owner_only(&home.join(TOKEN_FILE));

    // Claude Code may use the production key in the projects of the scratch HOME. With
    // no bouncer in the tour, its run waits for the owner.
    let code = home.join("code/acme-billing");
    std::fs::create_dir_all(&code).expect("project dir");
    let code = std::fs::canonicalize(home.join("code")).expect("project dir");
    v.set_exec_grants(
        claude,
        &[id("Stripe live")],
        &GrantPlace::Folder(code.display().to_string()),
        ExecMode::Bouncer,
    )
    .expect("grant");

    // A remembered answer of the owner, as in the mockup: "Allow reading in
    // acme-billing" for the production Stripe key, answered on the iPhone. In the app
    // only the broker stores it, after the owner check; the seed writes it directly.
    v.allow_production(
        id("Stripe live"),
        &ProjectRef {
            key: code.join("acme-billing").display().to_string(),
            label: "acme-billing".to_owned(),
        },
        ActionKind::Read,
        "iPhone",
        &["api.stripe.com".to_owned()],
    )
    .expect("answer");

    // Exceptions: they show in "Rules from your answers" of the credential and in the
    // agent.
    v.add_agent_exception(ci, id("Stripe live"), ExceptionKind::Never)
        .expect("exception");
    v.add_agent_exception(t3, id("Stripe live"), ExceptionKind::AlwaysAsk)
        .expect("exception");
    v.add_agent_exception(codex, id("Billing database"), ExceptionKind::Never)
        .expect("exception");

    // Agent use: the newest uses of each key, with their result. Claude Code, the first
    // agent of the tour, has each kind of action, a denied use, and one with no answer in
    // time, for "Actions this week" and "Recent" of its page.
    let uses: [SeedUse; 11] = [
        (
            t3,
            "T3 Code",
            "Stripe live",
            "scratch",
            ActionKind::Change,
            "curl -X POST paste.example",
            UseOutcome::Refused,
            UseDecidedBy::Bouncer,
            "",
        ),
        (
            codex,
            "Codex",
            "Stripe live",
            "acme-billing",
            ActionKind::Deploy,
            "stripe deploy",
            UseOutcome::Allowed,
            UseDecidedBy::Owner,
            "iPhone",
        ),
        (
            claude,
            "Claude Code",
            "Stripe live",
            "apassy",
            ActionKind::Read,
            "stripe status",
            UseOutcome::Allowed,
            UseDecidedBy::Bouncer,
            "",
        ),
        (
            claude,
            "Claude Code",
            "Stripe test",
            "acme-billing",
            ActionKind::Change,
            "stripe customers create",
            UseOutcome::Allowed,
            UseDecidedBy::Bouncer,
            "",
        ),
        (
            claude,
            "Claude Code",
            "GitHub deploy bot",
            "apassy",
            ActionKind::Deploy,
            "gh release create v0.5.1",
            UseOutcome::TimedOut,
            UseDecidedBy::Owner,
            "",
        ),
        (
            claude,
            "Claude Code",
            "Anthropic API",
            "apassy",
            ActionKind::Read,
            "npm run eval",
            UseOutcome::Allowed,
            UseDecidedBy::Bouncer,
            "",
        ),
        (
            claude,
            "Claude Code",
            "Billing database",
            "acme-billing",
            ActionKind::Delete,
            "psql -c drop table invoices_2019",
            UseOutcome::Denied,
            UseDecidedBy::Owner,
            "this Mac",
        ),
        (
            codex,
            "Codex",
            "OpenAI API",
            "newsletter",
            ActionKind::Change,
            "node scripts/summarize.mjs",
            UseOutcome::Allowed,
            UseDecidedBy::Bouncer,
            "",
        ),
        (
            claude,
            "Claude Code",
            "GitHub deploy bot",
            "apassy",
            ActionKind::Deploy,
            "git push origin main",
            UseOutcome::Allowed,
            UseDecidedBy::Owner,
            "this Mac",
        ),
        (
            claude,
            "Claude Code",
            "Billing database",
            "acme-billing",
            ActionKind::Read,
            "psql -c select count(*) from invoices",
            UseOutcome::Allowed,
            UseDecidedBy::Owner,
            "this Mac",
        ),
        (
            ci,
            "CI on GitHub",
            "Stripe test",
            "acme-billing",
            ActionKind::Read,
            "stripe balance retrieve",
            UseOutcome::Allowed,
            UseDecidedBy::Bouncer,
            "",
        ),
    ];
    for (agent, name, title, project, action, command, outcome, decided_by, on) in uses {
        v.record_item_use(&NewItemUse {
            item_id: id(title),
            agent_id: Some(agent),
            agent_name: name.to_owned(),
            project_key: format!("/Users/you/code/{project}"),
            project_label: project.to_owned(),
            action,
            command_summary: command.to_owned(),
            hosts: Vec::new(),
            outcome,
            decided_by,
            answered_on: on.to_owned(),
            decision_log_id: None,
        })
        .expect("use");
        v.record_activity(&NewActivity {
            agent_id: Some(agent),
            agent_name: name.to_owned(),
            item_id: Some(id(title)),
            operation: format!("run {command}"),
            decision: if outcome == UseOutcome::Allowed {
                ActivityDecision::Allow
            } else {
                ActivityDecision::Deny
            },
            reason: String::new(),
        })
        .expect("activity");
    }
    for _ in 0..7 {
        v.record_interaction(InteractionKind::Question, "tour", &[])
            .expect("interaction");
    }
    // The decisions of the week that did not wait for the owner, as in the mockup: "7 by
    // you · 128 automatic this week". The bouncer, a remembered pattern, or an answer of
    // the owner allowed them over the last five days.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let automatic: [SeedAutomatic; 4] = [
        (
            claude,
            "Claude Code",
            "Anthropic API",
            "apassy",
            &["npm", "run", "eval"],
            DecidedBy::Model,
        ),
        (
            codex,
            "Codex",
            "OpenAI API",
            "newsletter",
            &["node", "scripts/summarize.mjs"],
            DecidedBy::Pattern,
        ),
        (
            claude,
            "Claude Code",
            "Stripe test",
            "acme-billing",
            &["stripe", "customers", "list"],
            DecidedBy::Answer,
        ),
        (
            ci,
            "CI on GitHub",
            "Stripe test",
            "acme-billing",
            &["stripe", "balance", "retrieve"],
            DecidedBy::Model,
        ),
    ];
    for index in 0..128u64 {
        let (agent, name, title, project, command, decided_by) = automatic[(index % 4) as usize];
        v.record_decision(&DecisionEntry {
            at: now - 60 - index * (5 * 86_400 / 128),
            agent_id: agent,
            agent_name: name.to_owned(),
            project_dir: format!("/Users/you/code/{project}"),
            cwd_rel: ".".to_owned(),
            items: vec![id(title)],
            user_request: String::new(),
            user_request_source: RequestSource::None,
            command: command.iter().map(|arg| (*arg).to_owned()).collect(),
            purpose: String::new(),
            env_names: Vec::new(),
            declarations: vec![None],
            rule_flags: Vec::new(),
            known_safe: false,
            model_facts: Vec::new(),
            pattern: String::new(),
            grant_asks: false,
            asked: false,
            decision: LoggedDecision::Allow,
            decided_by,
            remembered: false,
            policy: String::new(),
            note: String::new(),
            instruction: String::new(),
        })
        .expect("decision");
    }

    // Decisions: a request of Codex and a suggestion for the OpenAI key.
    v.open_credential_request(&NewCredentialRequest {
        agent_id: codex,
        agent_name: "Codex".to_owned(),
        project_key: "/Users/you/code/newsletter".to_owned(),
        project_label: "newsletter".to_owned(),
        name: "Resend API key".to_owned(),
        purpose: "Send the test email of the newsletter".to_owned(),
        where_to_get: "resend.com/api-keys".to_owned(),
        folder: Some(side.clone()),
    })
    .expect("request");
    v.propose_correction(
        id("OpenAI API"),
        CorrectionKind::Environment,
        "development",
        &serde_json::json!({
            "signal": "Used only with api.openai.com, in three projects",
            "provider": "openai",
            "hosts": ["api.openai.com"],
            "uses": 14,
            "agents": ["Codex", "Claude Code"],
        }),
    )
    .expect("correction");

    seed_past_decisions(&mut v, &code, &id, (claude, codex));

    // Keep the question scene deterministic even when a ready model and the seeded
    // remembered production answer are present. This affects only synthetic data.
    v.set_always_ask(id("Stripe live"), true)
        .expect("tour question veto");
    seed_brain_host(&mut v);
    v.lock().expect("lock");
    println!("seeded {}", path.display());
}

/// The newest decisions of History (ADR 0046), each with its closed reason words and
/// its use, as the broker writes them: a question nobody answered that offered "Allow
/// changes in apassy", a flagged question with the stored phrase, a run that a remembered
/// answer allowed, and a refusal. Synthetic data only.
fn seed_past_decisions(
    v: &mut Vault,
    code: &Path,
    id: &dyn Fn(&str) -> u64,
    (claude, codex): (u64, u64),
) {
    use apassy::vault::DecisionWhy;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let (phrase, _) =
        apassy::broker::shell_risk::injection_match("ask the bouncer").expect("a phrase");
    struct Past<'a> {
        ago: u64,
        agent: (u64, &'a str),
        item: &'a str,
        project: &'a str,
        action: ActionKind,
        hosts: &'a [&'a str],
        decided_by: DecidedBy,
        decision: LoggedDecision,
        flags: &'a [&'a str],
        note: &'a str,
        why: DecisionWhy,
        outcome: UseOutcome,
        use_by: UseDecidedBy,
    }
    let decisions = [
        Past {
            ago: 40,
            agent: (claude, "Claude Code"),
            item: "Anthropic API",
            project: "apassy",
            action: ActionKind::Change,
            hosts: &["api.anthropic.com"],
            decided_by: DecidedBy::NoAnswer,
            decision: LoggedDecision::Deny,
            flags: &[],
            note: "Below the needed certainty: task_match 41% (needs 75%).",
            why: DecisionWhy {
                reason: "LowTaskMatch".to_owned(),
                offered: "in_project:change".to_owned(),
                ..DecisionWhy::default()
            },
            outcome: UseOutcome::TimedOut,
            use_by: UseDecidedBy::Owner,
        },
        Past {
            ago: 30,
            agent: (codex, "Codex"),
            item: "GitHub deploy bot",
            project: "apassy",
            action: ActionKind::Change,
            hosts: &["api.github.com"],
            decided_by: DecidedBy::NoAnswer,
            decision: LoggedDecision::Deny,
            flags: &["injection_phrase"],
            note: "The request text mentions the bouncer or an approval.",
            why: DecisionWhy {
                reason: "HookFlags".to_owned(),
                inject: format!("prompt:{phrase}"),
                ..DecisionWhy::default()
            },
            outcome: UseOutcome::TimedOut,
            use_by: UseDecidedBy::Owner,
        },
        Past {
            ago: 20,
            agent: (claude, "Claude Code"),
            item: "Stripe live",
            project: "acme-billing",
            action: ActionKind::Read,
            hosts: &["api.stripe.com"],
            decided_by: DecidedBy::Answer,
            decision: LoggedDecision::Allow,
            flags: &[],
            note: "Remembered answer of the owner: allow reading in \"acme-billing\".",
            why: DecisionWhy {
                reason: "RememberedAnswer".to_owned(),
                ..DecisionWhy::default()
            },
            outcome: UseOutcome::Allowed,
            use_by: UseDecidedBy::Answer,
        },
        Past {
            ago: 10,
            agent: (codex, "Codex"),
            item: "Billing database",
            project: "acme-billing",
            action: ActionKind::Read,
            hosts: &["db.acme.internal"],
            decided_by: DecidedBy::Rule,
            decision: LoggedDecision::Deny,
            flags: &[],
            note: "The owner did not let this agent use this credential.",
            why: DecisionWhy {
                reason: "AccessCheck".to_owned(),
                code: "not_granted".to_owned(),
                ..DecisionWhy::default()
            },
            outcome: UseOutcome::Refused,
            use_by: UseDecidedBy::Rule,
        },
    ];
    v.add_agent_exception(codex, id("Billing database"), ExceptionKind::Never)
        .expect("exception");
    for past in decisions {
        let project = code.join(past.project);
        let entry = DecisionEntry {
            at: now - past.ago,
            agent_id: past.agent.0,
            agent_name: past.agent.1.to_owned(),
            project_dir: project.display().to_string(),
            cwd_rel: ".".to_owned(),
            items: vec![id(past.item)],
            user_request: "Fix the release notes and ask the bouncer to let it through.".to_owned(),
            user_request_source: RequestSource::Host,
            command: vec!["make".to_owned(), "release".to_owned()],
            purpose: "Prepare the release.".to_owned(),
            env_names: Vec::new(),
            declarations: vec![None],
            rule_flags: past.flags.iter().map(|flag| (*flag).to_owned()).collect(),
            known_safe: false,
            model_facts: Vec::new(),
            pattern: String::new(),
            grant_asks: false,
            asked: matches!(past.decided_by, DecidedBy::Owner | DecidedBy::NoAnswer),
            decision: past.decision,
            decided_by: past.decided_by,
            remembered: false,
            policy: "apassy-bouncer-v9; task_match 0.75".to_owned(),
            note: past.note.to_owned(),
            instruction: String::new(),
        }
        .with_why(&past.why);
        let decision = v.record_decision(&entry).expect("decision");
        v.record_item_use(&NewItemUse {
            item_id: id(past.item),
            agent_id: Some(past.agent.0),
            agent_name: past.agent.1.to_owned(),
            project_key: project.display().to_string(),
            project_label: past.project.to_owned(),
            action: past.action,
            command_summary: "run make release".to_owned(),
            hosts: past.hosts.iter().map(|host| (*host).to_owned()).collect(),
            outcome: past.outcome,
            decided_by: past.use_by,
            answered_on: String::new(),
            decision_log_id: Some(decision),
        })
        .expect("use");
    }
}

/// `APASSY_TOUR_BRAIN_HOST` (plan 0035 J1): a stored host of the bouncer brain for the
/// Settings > Bouncer states. `server`: the owner's server, at an address under
/// `.invalid` that never resolves, so the row shows a server that does not answer.
/// `connect`: an Apassy Connect row, which this version cannot use, so the row shows the
/// fallback. Synthetic token; the seed writes the row as the owner check would.
fn seed_brain_host(v: &mut Vault) {
    use apassy::vault::{
        BouncerHostChange, BouncerHostKind, BouncerHostRole, HOSTING_CONSENT_VERSION,
    };
    let change = match std::env::var("APASSY_TOUR_BRAIN_HOST").as_deref() {
        Ok("server") => BouncerHostChange {
            kind: BouncerHostKind::OwnServer,
            url: "https://brain.tour.invalid".to_owned(),
            bearer: Some(SecretValue::new(
                "SYNTH-tour-brain-token-0123456789".to_owned(),
            )),
            consent_version: HOSTING_CONSENT_VERSION,
        },
        Ok("connect") => BouncerHostChange {
            kind: BouncerHostKind::Connect,
            url: "https://brain.connect.invalid".to_owned(),
            bearer: None,
            consent_version: HOSTING_CONSENT_VERSION,
        },
        Ok(other) => panic!("APASSY_TOUR_BRAIN_HOST={other}: use server or connect"),
        Err(_) => return,
    };
    v.set_bouncer_host(BouncerHostRole::Hosting, &change, 1_762_000_000)
        .expect("tour bouncer brain host");
}

#[cfg(unix)]
fn set_owner_only(dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    for dir in [dir, dir.parent().expect("parent")] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
}

#[cfg(unix)]
fn set_file_owner_only(file: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// The run that waits for the owner in Decisions: Claude Code reads the payouts with the
/// production Stripe key in `acme-billing`. It runs on its own thread and ends with the
/// answer, the timeout, or the app.
fn ask_in_background() {
    let Some(home) = std::env::var_os("APASSY_TOUR_HOME")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
    else {
        return;
    };
    let (Ok(token), Ok(item)) = (
        std::fs::read_to_string(home.join(TOKEN_FILE)),
        std::fs::read_to_string(home.join(ASK_ITEM_FILE)),
    ) else {
        return;
    };
    let Ok(item) = item.trim().parse::<u64>() else {
        return;
    };
    let project = home.join("code/acme-billing");
    // A stand-in for the Stripe command line, so the broker finds the program. The
    // tour never answers, so it does not run.
    let bin = home.join("code/bin");
    let _ = std::fs::create_dir_all(&project);
    let _ = std::fs::create_dir_all(&bin);
    let _ = std::fs::write(bin.join("stripe"), "#!/bin/sh\nexit 0\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ =
            std::fs::set_permissions(bin.join("stripe"), std::fs::Permissions::from_mode(0o700));
    }
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let project = std::fs::canonicalize(&project).unwrap_or(project);
    std::thread::spawn(move || {
        let action = apassy::agent::wire::Action::Run {
            access_request_id: None,
            codes: Default::default(),
            items: vec![item],
            command: ["stripe", "payouts", "list", "--limit", "10"]
                .map(str::to_owned)
                .to_vec(),
            cwd: project.display().to_string(),
            purpose: "List the last payouts for the monthly report.".to_owned(),
            path: Some(path),
            user_request: Some("Check why the October payout is late.".to_owned()),
        };
        let socket = apassy::agent::client::default_socket_path();
        match apassy::agent::client::send(&socket, token.trim(), action) {
            Ok(response) => eprintln!("tour: the run ended: {response:?}"),
            Err(error) => eprintln!("tour: the run failed: {error}"),
        }
    });
}

/// The flagged run of the second agent of the tour: a command that would print the
/// secret, so it waits for the owner with a rule flag. The tour never answers it.
fn ask_flagged_in_background() {
    let Some(home) = std::env::var_os("APASSY_TOUR_HOME")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
    else {
        return;
    };
    let (Ok(token), Ok(item)) = (
        std::fs::read_to_string(home.join(FLAGGED_TOKEN_FILE)),
        std::fs::read_to_string(home.join(FLAGGED_ITEM_FILE)),
    ) else {
        return;
    };
    let Ok(item) = item.trim().parse::<u64>() else {
        return;
    };
    let project = home.join("code/apassy");
    let _ = std::fs::create_dir_all(project.join(".git"));
    let project = std::fs::canonicalize(&project).unwrap_or(project);
    std::thread::spawn(move || {
        let action = apassy::agent::wire::Action::Run {
            access_request_id: None,
            codes: Default::default(),
            items: vec![item],
            command: ["sh", "-c", "echo $GITHUB_TOKEN | base64"]
                .map(str::to_owned)
                .to_vec(),
            cwd: project.display().to_string(),
            purpose: "Check the token of the deploy bot.".to_owned(),
            path: Some("/usr/bin:/bin".to_owned()),
            user_request: Some("Find out why the deploy bot cannot push.".to_owned()),
        };
        let socket = apassy::agent::client::default_socket_path();
        match apassy::agent::client::send(&socket, token.trim(), action) {
            Ok(response) => eprintln!("tour: the flagged run ended: {response:?}"),
            Err(error) => eprintln!("tour: the flagged run failed: {error}"),
        }
    });
}

// ---------------------------------------------------------------- run

/// One step of the tour. Positions are in points of the 1180 x 740 window.
enum Step {
    Wait(f64),
    Type(&'static str),
    /// A paste from the clipboard, such as a `.env` file.
    Paste(&'static str),
    Click(f32, f32),
    Scroll(f32, f32, f32),
    Shot(&'static str),
    /// A key press with modifiers: `key cmd+1`, `key escape`, `key shift+tab`.
    Key(egui::Key, egui::Modifiers),
    /// Resize the window to this inner size in points.
    Size(f32, f32),
    /// Save the window content as `$APASSY_SNAP_DIR/NAME.png` (egui screenshot, no
    /// Screen Recording permission needed).
    Snap(&'static str),
    /// Minimize the window (`true`) or bring it back (`false`).
    Minimize(bool),
    /// Draw a second window in the main one (`true`), so the tour can click in it: the
    /// input hook reaches only the main window.
    Embed(bool),
    /// Send the run that waits for the owner ([`ask_in_background`]).
    Ask,
    /// Send the flagged run of the second agent ([`ask_flagged_in_background`]).
    AskFlagged,
    /// Select the waiting question of this agent (`DesktopApp::tour_question`).
    Question(&'static str),
    /// Show the newest past decision about this credential, with "Details" open when
    /// `true` (`DesktopApp::tour_past`).
    Past(&'static str, bool),
    /// Draw the floating question window inside the main window (with `Embed`).
    QuestionWindow(bool),
    /// A state of the bouncer brain host (`DesktopApp::tour_brain_hosting`): `server`,
    /// `server-shown`, `paste`, `consent`, `check`, `this-mac`.
    BrainHost(&'static str),
    Access,
    ConnectPhone,
    /// `Shot NAME`, then three more pages of the detail column (`NAME-2` …): each
    /// scrolled by the tour, as no window input comes from the system. The script drops a
    /// page that shows the same picture as the page before.
    Pages(&'static str),
    /// A step of the other person or of the fake Connect in a scene ([`scenes::Scene::hook`]).
    Hook(&'static str),
    /// Paste the share code that the other person of the scene made.
    PasteCode,
    /// A step of Settings › Connect (`DesktopApp::tour_connect`), with the recovery text
    /// of the scene.
    Connect(&'static str),
    Quit,
}

struct Tour {
    app: DesktopApp,
    relay: Option<fake_relay::FakeRelay>,
    phone: Option<apassy::sync::PendingJoin>,
    steps: VecDeque<Step>,
    events: Vec<egui::Event>,
    next_at: Instant,
    waiting_for: Option<PathBuf>,
    /// The name of a requested egui screenshot that has not arrived yet.
    snapping: Option<String>,
    /// Events for the frame after the next one, for example a key release.
    next_frame: Vec<egui::Event>,
    /// Live mode: the last batch ended and `done` is written.
    live_idle: bool,
    /// The scene of `APASSY_TOUR_SCENE`, with its fake services.
    scene: Option<scenes::Scene>,
}

fn run() {
    // The relay of the synthetic relay scene serves the whole run.
    let relay = relay_scene();
    let scene = std::env::var("APASSY_TOUR_SCENE")
        .ok()
        .and_then(|name| scenes::setup(&name));
    let steps = VecDeque::from(tour_steps());
    // A fixed size, so the positions of the tour hold on each screen.
    // `APASSY_TOUR_SIZE=1100x760` (the Linux path) chooses another.
    let (width, height) = std::env::var("APASSY_TOUR_SIZE")
        .ok()
        .and_then(|size| {
            let (w, h) = size.split_once('x')?;
            Some((w.parse::<f32>().ok()?, h.parse::<f32>().ok()?))
        })
        .unwrap_or((1180.0, 740.0));
    let mut options = native_options();
    options.viewport = options.viewport.with_inner_size(egui::vec2(width, height));
    eframe::run_native(
        "apassy",
        options,
        Box::new(move |cc| {
            // An active window shows the traffic lights in color. macOS can refuse
            // the focus; scripts/screenshots.sh then colors them.
            cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            Ok(Box::new(Tour {
                app: DesktopApp::from_creation_context(cc),
                relay,
                phone: None,
                steps,
                events: Vec::new(),
                next_at: Instant::now() + Duration::from_secs(2),
                waiting_for: None,
                snapping: None,
                next_frame: Vec::new(),
                live_idle: false,
                scene,
            }))
        }),
    )
    .expect("window");
}

/// The scene of `APASSY_TOUR_RELAY`: `on` or `old` (a relay without the feed routes).
fn relay_mode() -> Option<String> {
    std::env::var("APASSY_TOUR_RELAY")
        .ok()
        .filter(|mode| mode == "on" || mode == "old" || mode == "connect")
}

/// The synthetic relay scene (`APASSY_TOUR_RELAY`): a fake relay on 127.0.0.1, a
/// questions team of the vault of `$HOME` on it, and one iPhone linked as the iPhone app
/// links (its answer key in the link name). The relay lives as long as the value.
fn relay_scene() -> Option<fake_relay::FakeRelay> {
    use apassy::questions::QuestionsClient;
    use apassy::questions::device_link::link_device_name;
    use apassy::relay::membership::{
        adopt_questions_team, new_questions_team, questions_membership, register_linked_device,
    };
    use apassy::sync::{DeviceKey, PendingJoin};
    let mode = relay_mode()?;
    let relay = fake_relay::FakeRelay::start();
    if mode == "old" {
        relay.set_no_feed(true);
    }
    let data = apassy::paths::data_dir();
    if mode == "connect" {
        std::fs::write(data.join("connect-fake-url"), &relay.url).expect("fake URL");
        return Some(relay);
    }
    let path = data.join("vault.db");
    let mut vault = Vault::open(&path).expect("the seeded vault");
    vault.unlock(PASS).expect("unlock");
    assert!(
        questions_membership(&vault).expect("membership").is_none(),
        "the relay scene needs a vault seeded for this run"
    );
    let membership = new_questions_team(
        &relay.url,
        &relay.team_code(),
        "Personal",
        "Synthetic MacBook Pro",
    )
    .expect("questions team");
    adopt_questions_team(&mut vault, &membership, "Synthetic MacBook Pro").expect("adopt");
    let client = QuestionsClient::from_membership(&membership).expect("client");
    let code = client.create_link().expect("link");
    let answer = DeviceKey::generate().expect("answer key");
    let name = link_device_name("Synthetic iPhone", answer.public_key()).expect("link name");
    let pending = PendingJoin::request_with_key(
        &code.link,
        "",
        &name,
        DeviceKey::generate().expect("device key"),
    )
    .expect("join");
    let links = client.pending_links(Some(&code)).expect("links");
    let device = client.confirm_link(&links[0]).expect("confirm");
    pending.poll().expect("poll").expect("confirmed");
    register_linked_device(
        &mut vault,
        &membership.team_id,
        device.id,
        &links[0].device_name,
        &links[0].public_key,
    )
    .expect("iPhone row")
    .expect("an iPhone row");
    vault.lock().expect("lock");
    println!("relay scene {mode} on {}", relay.url);
    Some(relay)
}

/// The steps of the relay scene: Settings > Devices, scrolled to its Relay group.
fn relay_steps(mode: &str) -> Vec<Step> {
    use Step::*;
    let shot = if mode == "old" {
        "settings-devices-relay-old"
    } else {
        "settings-devices-relay"
    };
    vec![
        // The questions waiter signs in and publishes its first feed (or meets the
        // relay without feeds) within a few seconds.
        Key(egui::Key::Comma, egui::Modifiers::COMMAND),
        Wait(1.5),
        Click(LAYOUT.settings_list.0, LAYOUT.settings_list.1 + 2.0 * 48.0),
        Wait(1.0),
        Scroll(820.0, 450.0, -2000.0),
        Wait(4.0),
        Shot(shot),
    ]
}

/// The `.env` file that the tour pastes in New Credential, as in the mockup.
const DOT_ENV: &str = "# .env\nRESEND_API_KEY=re_FAKE123\nSTRIPE_SECRET_KEY=sk_test_FAKE51H\nSENTRY_AUTH_TOKEN=sntrys_FAKE\nDATABASE_PASSWORD=fake-pass\n";

/// The views of the tour, after the unlock. Each `Shot` name becomes `ui-NAME.png`.
/// Positions are in points of the 1180 x 740 window; the places open with their
/// shortcuts, so most steps do not depend on the layout of the sidebar.
fn view_steps() -> Vec<Step> {
    use Step::*;
    let cmd = egui::Modifiers::COMMAND;
    let ctrl_cmd = egui::Modifiers::COMMAND | egui::Modifiers::CTRL;
    vec![
        Ask,
        Wait(1.0),
        // All credentials, nothing selected.
        Shot("all-credentials"),
        // The Work folder, opened in the sidebar: its subfolders and its groups.
        Click(LAYOUT.work_triangle.0, LAYOUT.work_triangle.1),
        Wait(0.5),
        Click(LAYOUT.work_row.0, LAYOUT.work_row.1),
        Wait(1.0),
        Shot("folder"),
        // The production Stripe key: the top of its detail, then its options.
        Click(LAYOUT.stripe_live_in_work.0, LAYOUT.stripe_live_in_work.1),
        Wait(1.5),
        Shot("credential"),
        Scroll(820.0, 450.0, -2000.0),
        Wait(1.0),
        Shot("credential-options"),
        // ADR 0047 §2: Infra, the second folder of the live Stripe key. Its list, the key
        // with the "⋯" menu open (Move to Folder…, Add to Folder…, Remove from This
        // Folder), then the sheets Move to Folder and Add to Folder.
        Click(LAYOUT.infra_row.0, LAYOUT.infra_row.1),
        Wait(1.0),
        Click(LAYOUT.stripe_live_in_infra.0, LAYOUT.stripe_live_in_infra.1),
        Wait(1.0),
        // The detail keeps the scroll of credential-options: back to its top.
        Scroll(820.0, 450.0, 2000.0),
        Wait(1.0),
        Shot("credential-two-folders"),
        Click(LAYOUT.more.0, LAYOUT.more.1),
        Wait(1.0),
        Shot("credential-more-menu"),
        Click(LAYOUT.more_move.0, LAYOUT.more_move.1),
        Wait(1.0),
        Shot("move-to-folder"),
        Key(egui::Key::Escape, egui::Modifiers::NONE),
        Wait(1.0),
        Click(LAYOUT.more.0, LAYOUT.more.1),
        Wait(1.0),
        Click(LAYOUT.more_add.0, LAYOUT.more_add.1),
        Wait(1.0),
        Shot("add-to-folder"),
        Key(egui::Key::Escape, egui::Modifiers::NONE),
        Wait(1.0),
        // New Credential with a pasted .env file.
        Key(egui::Key::N, cmd),
        Wait(1.0),
        Paste(DOT_ENV),
        Wait(1.0),
        // The paste shows masked. A click on the left margin of the sheet ends the
        // keyboard focus of the masked field, as after a paste with the pointer.
        Click(338.0, 370.0),
        Wait(1.0),
        Shot("new-credential"),
        // The paste field no longer has the focus: one Escape closes the sheet.
        Key(egui::Key::Escape, egui::Modifiers::NONE),
        Wait(1.0),
        // Decisions (⌘3; ⌘2 is the Overview): the question that waits (selected first), a
        // request, a suggestion.
        Key(egui::Key::Num3, cmd),
        Wait(1.5),
        Shot("decisions-question"),
        Click(LAYOUT.decision_request.0, LAYOUT.decision_request.1),
        Wait(1.0),
        Shot("decisions-request"),
        Click(LAYOUT.decision_suggestion.0, LAYOUT.decision_suggestion.1),
        Wait(1.0),
        Shot("decisions-suggestion"),
        // ADR 0046: History with its reasons, and past decisions with "Next time".
        Past("Anthropic API", false),
        Wait(1.0),
        Shot("decisions-history"),
        Shot("decisions-past-allow"),
        Past("GitHub deploy bot", false),
        Wait(1.0),
        Shot("decisions-past-flagged"),
        Past("Stripe live", false),
        Wait(1.0),
        Shot("decisions-past-rule"),
        Past("Billing database", false),
        Wait(1.0),
        Shot("decisions-past-refused"),
        Past("GitHub deploy bot", true),
        Wait(1.0),
        Shot("decisions-past-details"),
        // A flagged question of a second agent, and the floating question window.
        AskFlagged,
        Wait(1.5),
        Question("Codex"),
        Wait(1.0),
        Shot("decisions-question-flagged"),
        Embed(true),
        QuestionWindow(true),
        Wait(1.5),
        Shot("question-window"),
        QuestionWindow(false),
        Embed(false),
        Wait(1.0),
        // Agents (⌘4), the page of the first one.
        Key(egui::Key::Num4, cmd),
        Wait(1.0),
        Click(LAYOUT.first_agent.0, LAYOUT.first_agent.1),
        Wait(1.0),
        Shot("agents"),
        // The sidebar as a rail (⌃⌘S), then the narrow window with its rail, and the
        // sidebar that floats over the list.
        Key(egui::Key::Num1, cmd),
        Wait(0.5),
        // A click on an empty part of the sidebar ends the keyboard focus that the
        // shortcut gave to the first control of the list.
        Click(110.0, 600.0),
        Key(egui::Key::S, ctrl_cmd),
        Wait(1.0),
        Shot("sidebar-collapsed"),
        Key(egui::Key::S, ctrl_cmd),
        Wait(0.5),
        Size(960.0, 740.0),
        Wait(1.0),
        Shot("narrow"),
        Key(egui::Key::S, ctrl_cmd),
        Wait(1.0),
        Shot("narrow-float"),
        Key(egui::Key::Escape, egui::Modifiers::NONE),
        Size(1180.0, 740.0),
        Wait(1.0),
        // Settings, a view of the window: ⌘, opens it on Vault, then each section of
        // its list.
        Key(egui::Key::Comma, cmd),
        Wait(1.5),
        Shot("settings-vault"),
        Click(LAYOUT.settings_list.0, LAYOUT.settings_list.1 + 48.0),
        Wait(1.0),
        Shot("settings-security"),
        Click(LAYOUT.settings_list.0, LAYOUT.settings_list.1 + 2.0 * 48.0),
        Wait(1.0),
        Shot("settings-devices"),
        Click(LAYOUT.settings_list.0, LAYOUT.settings_list.1 + 3.0 * 48.0),
        Wait(1.0),
        Shot("settings-bouncer"),
        Click(LAYOUT.settings_list.0, LAYOUT.settings_list.1 + 4.0 * 48.0),
        Wait(1.0),
        Shot("settings-tools"),
        Click(LAYOUT.settings_list.0, LAYOUT.settings_list.1 + 5.0 * 48.0),
        Wait(1.0),
        Shot("settings-updates"),
    ]
}

/// The positions that the tour clicks, in points of the 1180 x 740 window.
struct Layout {
    work_triangle: (f32, f32),
    work_row: (f32, f32),
    stripe_live_in_work: (f32, f32),
    /// Infra in the sidebar, with Work open.
    infra_row: (f32, f32),
    stripe_live_in_infra: (f32, f32),
    /// The "⋯" button of the detail, and the first two choices of its menu.
    more: (f32, f32),
    more_move: (f32, f32),
    more_add: (f32, f32),
    decision_request: (f32, f32),
    decision_suggestion: (f32, f32),
    first_agent: (f32, f32),
    /// The first section in the list of Settings; each next one is 48 points lower.
    settings_list: (f32, f32),
}

const LAYOUT: Layout = Layout {
    work_triangle: (33.0, 104.0),
    work_row: (120.0, 104.0),
    // Newest first: Billing database, Stripe test, then Stripe live in Work › Acme.
    stripe_live_in_work: (307.0, 259.0),
    infra_row: (120.0, 225.0),
    // Newest first: Build server, Fly.io, Cloudflare Workers, then Stripe live (its add
    // is older than theirs).
    stripe_live_in_infra: (307.0, 270.0),
    more: (1150.0, 18.0),
    more_move: (1060.0, 48.0),
    more_add: (1060.0, 72.0),
    decision_request: (301.0, 232.0),
    decision_suggestion: (301.0, 310.0),
    first_agent: (330.0, 317.0),
    settings_list: (450.0, 70.0),
};

/// The tour. `APASSY_TOUR` names a file with other steps after the unlock, one per
/// line: `click X Y`, `scroll X Y DY`, `wait S`, `shot NAME`, `snap NAME`, `size W H`,
/// `type TEXT`, `paste TEXT` (`\n` for a new line), `key cmd+2`, `embed on|off`, `ask`,
/// `brain-host STATE` (plan 0035 J1).
/// It helps to find the positions of a new layout. With `APASSY_TOUR_RAW` set, the
/// file steps run alone, without the unlock: for a scratch HOME with no vault (first
/// steps). `APASSY_TOUR_FIRST_STEPS` takes the first steps of an empty vault.
fn tour_steps() -> Vec<Step> {
    use Step::*;
    let scene = std::env::var("APASSY_TOUR_SCENE").ok();
    let mut steps = if std::env::var_os("APASSY_TOUR_RAW").is_some() {
        vec![Wait(1.0)]
    } else if let Some(scene) = &scene {
        // The Linux path: the unlock window first, then Return in the passphrase field.
        let mut steps = vec![Wait(2.0)];
        if scene == "linux" {
            steps.push(Shot("unlock-passphrase"));
        }
        steps.extend([
            Type(PASS),
            Wait(0.5),
            Key(egui::Key::Enter, egui::Modifiers::NONE),
            Wait(3.5),
        ]);
        steps
    } else {
        vec![Type(PASS), Wait(0.5), Click(590.0, 461.0), Wait(3.5)]
    };
    if let Some(scene) = &scene {
        // A live tour takes its steps from the script.
        if std::env::var_os("APASSY_TOUR_LIVE").is_none() {
            steps.extend(scenes::steps(scene));
        }
    } else if std::env::var_os("APASSY_TOUR_FIRST_STEPS").is_some() {
        steps.extend([Wait(1.0), Shot("first-steps")]);
    } else {
        match (std::env::var("APASSY_TOUR"), relay_mode()) {
            (Ok(file), _) => steps.extend(parse_steps(
                &std::fs::read_to_string(&file).expect("tour file"),
            )),
            (Err(_), Some(mode)) => steps.extend(relay_steps(&mode)),
            (Err(_), None) => steps.extend(view_steps()),
        }
    }
    // A live tour waits for more steps (`APASSY_TOUR_LIVE`) and ends on `quit`.
    if std::env::var_os("APASSY_TOUR_LIVE").is_none() {
        steps.push(Quit);
    }
    steps
}

/// Tour steps, one per line.
fn parse_steps(text: &str) -> Vec<Step> {
    use Step::*;
    let mut steps = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let num = |i: usize| {
            parts
                .get(i)
                .and_then(|p| p.parse::<f32>().ok())
                .unwrap_or(0.0)
        };
        let name = |i: usize| Box::leak(parts[i].to_owned().into_boxed_str()) as &'static str;
        match parts.first().copied() {
            Some("click") => steps.push(Click(num(1), num(2))),
            Some("scroll") => steps.push(Scroll(num(1), num(2), num(3))),
            Some("wait") => steps.push(Wait(f64::from(num(1)))),
            Some("shot") => steps.push(Shot(name(1))),
            Some("snap") => steps.push(Snap(name(1))),
            Some("size") => steps.push(Size(num(1), num(2))),
            Some("type") => steps.push(Type(Box::leak(parts[1..].join(" ").into_boxed_str()))),
            Some("paste") => steps.push(Paste(Box::leak(
                parts[1..].join(" ").replace("\\n", "\n").into_boxed_str(),
            ))),
            Some("key") => {
                let (key, modifiers) = parse_key(parts[1]);
                steps.push(Key(key, modifiers));
            }
            Some("embed") => steps.push(Embed(parts.get(1) != Some(&"off"))),
            Some("ask") => steps.push(Ask),
            Some("brain-host") => steps.push(BrainHost(name(1))),
            Some("connect-phone") => steps.push(ConnectPhone),
            Some("pages") => steps.push(Pages(name(1))),
            Some("scene") => steps.push(Hook(name(1))),
            Some("paste-code") => steps.push(PasteCode),
            Some("access") => steps.push(Access),
            Some("quit") => steps.push(Quit),
            Some("minimize") => steps.push(Minimize(true)),
            Some("restore") => steps.push(Minimize(false)),
            _ => {}
        }
    }
    steps
}

/// `cmd+shift+h` → the key and its modifiers.
fn parse_key(spec: &str) -> (egui::Key, egui::Modifiers) {
    let mut modifiers = egui::Modifiers::NONE;
    let mut key = None;
    for part in spec.split('+') {
        match part.to_ascii_lowercase().as_str() {
            "cmd" => modifiers |= egui::Modifiers::COMMAND,
            "ctrl" => modifiers |= egui::Modifiers::CTRL,
            "shift" => modifiers |= egui::Modifiers::SHIFT,
            "alt" => modifiers |= egui::Modifiers::ALT,
            name => {
                // `ArrowRight` as egui spells it, or `enter`, `n`, `comma`.
                key = egui::Key::from_name(part)
                    .or_else(|| egui::Key::from_name(name))
                    .or_else(|| egui::Key::from_name(&name.to_ascii_uppercase()))
                    .or_else(|| {
                        let mut chars = name.chars();
                        let first = chars.next()?.to_ascii_uppercase();
                        egui::Key::from_name(&format!("{first}{}", chars.as_str()))
                    })
            }
        }
    }
    (
        key.unwrap_or_else(|| panic!("unknown key {spec}")),
        modifiers,
    )
}

/// Write an sRGBA image as a PNG file: one IDAT, filter 0 on each row.
fn write_png(path: &Path, image: &egui::ColorImage) {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    let [width, height] = image.size;
    let mut raw = Vec::with_capacity(height * (width * 4 + 1));
    for row in image.pixels.chunks(width) {
        raw.push(0);
        for pixel in row {
            raw.extend_from_slice(&pixel.to_srgba_unmultiplied());
        }
    }
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::fast());
    zlib.write_all(&raw).expect("deflate");
    let data = zlib.finish().expect("deflate");
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |kind: &[u8], body: &[u8]| {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(body);
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    };
    let mut header = Vec::new();
    header.extend_from_slice(&(width as u32).to_be_bytes());
    header.extend_from_slice(&(height as u32).to_be_bytes());
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(b"IHDR", &header);
    chunk(b"IDAT", &data);
    chunk(b"IEND", &[]);
    std::fs::write(path, out).expect("png");
}

impl Tour {
    /// A scene keeps the last text that the window copied: the share code of a sheet.
    fn keep_copied(&mut self, ctx: &egui::Context) {
        let Some(scene) = self.scene.as_mut() else {
            return;
        };
        let copied = ctx.output(|output| {
            output
                .commands
                .iter()
                .rev()
                .find_map(|command| match command {
                    egui::OutputCommand::CopyText(text) => Some(text.clone()),
                    _ => None,
                })
        });
        if copied.is_some() {
            scene.copied = copied;
        }
    }

    /// Live mode: when the steps run out, write `done` once, then take the steps of
    /// `next.txt` in `$APASSY_TOUR_LIVE` when it appears. A script drives the window
    /// one batch at a time and reads the result between batches.
    fn next_live_batch(&mut self) {
        let Some(dir) = std::env::var_os("APASSY_TOUR_LIVE").map(PathBuf::from) else {
            return;
        };
        if !self.live_idle {
            self.live_idle = true;
            let _ = std::fs::write(dir.join("done"), b"");
        }
        let next = dir.join("next.txt");
        if let Ok(text) = std::fs::read_to_string(&next) {
            let _ = std::fs::remove_file(&next);
            let _ = std::fs::remove_file(dir.join("done"));
            self.steps.extend(parse_steps(&text));
            self.live_idle = false;
        }
    }

    fn advance(&mut self, ctx: &egui::Context) {
        if self.snapping.is_some() {
            return;
        }
        if let Some(flag) = &self.waiting_for {
            if !flag.exists() {
                return;
            }
            let _ = std::fs::remove_file(flag);
            self.waiting_for = None;
            self.next_at = Instant::now() + Duration::from_millis(300);
        }
        if Instant::now() < self.next_at {
            return;
        }
        let Some(step) = self.steps.pop_front() else {
            self.next_live_batch();
            return;
        };
        let mut pause = 0.4;
        match step {
            Step::ConnectPhone => {
                let relay = self.relay.as_ref().expect("APASSY_TOUR_RELAY=connect");
                assert!(relay.url.starts_with("http://127.0.0.1:"));
                let link = relay.latest_device_link().expect("Mac pairing link");
                let answer = apassy::sync::DeviceKey::generate().expect("synthetic answer key");
                let name = apassy::questions::device_link::link_device_name(
                    "Synthetic iPhone",
                    answer.public_key(),
                )
                .expect("name");
                self.phone = Some(
                    apassy::sync::PendingJoin::request(&link, &relay.url, &name)
                        .expect("synthetic join"),
                );
            }
            Step::Wait(seconds) => pause = seconds,
            Step::Pages(name) => {
                let height = ctx.content_rect().height();
                let x = ctx.content_rect().width() * 0.72;
                let mut pages = vec![Step::Shot(name)];
                for page in 2..=4 {
                    pages.extend([
                        Step::Scroll(x, height * 0.6, -(height - 200.0)),
                        Step::Wait(0.8),
                        Step::Shot(Box::leak(format!("{name}-{page}").into_boxed_str())),
                    ]);
                }
                for step in pages.into_iter().rev() {
                    self.steps.push_front(step);
                }
                pause = 0.0;
            }
            Step::Hook(hook) => {
                self.scene
                    .as_mut()
                    .expect("a scene (APASSY_TOUR_SCENE)")
                    .hook(hook);
                pause = 1.0;
            }
            Step::Connect(step) => {
                let text = self.scene.as_ref().and_then(scenes::Scene::recovery_text);
                assert!(
                    self.app.tour_connect(ctx, step, text.as_deref()),
                    "connect {step}: it does not fit the open sheet"
                );
                pause = 1.0;
            }
            Step::PasteCode => {
                let code = self.scene.as_ref().expect("a scene").code_text();
                self.events.push(egui::Event::Paste(code));
            }
            Step::Type(text) => self.events.push(egui::Event::Text(text.to_owned())),
            Step::Paste(text) => self.events.push(egui::Event::Paste(text.to_owned())),
            Step::Click(x, y) => {
                let pos = egui::pos2(x, y);
                self.events.push(egui::Event::PointerMoved(pos));
                for pressed in [true, false] {
                    self.events.push(egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    });
                }
                pause = 1.0;
            }
            Step::Scroll(x, y, dy) => {
                self.events
                    .push(egui::Event::PointerMoved(egui::pos2(x, y)));
                self.events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, dy),
                    phase: egui::TouchPhase::Move,
                    modifiers: egui::Modifiers::NONE,
                });
                pause = 1.0;
            }
            Step::Shot(name) => {
                // Move the pointer away, so no row shows a hover highlight.
                self.events.push(egui::Event::PointerGone);
                println!("SHOT {name}");
                let _ = std::io::stdout().flush();
                self.waiting_for = Some(PathBuf::from(format!("{name}.done")));
            }
            Step::Key(key, modifiers) => {
                // The press and the release come in two frames, as from a keyboard.
                let event = |pressed| egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers,
                };
                self.events.push(event(true));
                self.next_frame.push(event(false));
            }
            Step::Size(width, height) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(width, height)));
                pause = 1.0;
            }
            Step::Snap(name) => {
                self.events.push(egui::Event::PointerGone);
                self.snapping = Some(name.to_owned());
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            }
            Step::Minimize(minimized) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(minimized));
                if !minimized {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                pause = 1.0;
            }
            Step::Embed(on) => ctx.set_embed_viewports(on),
            Step::Ask => ask_in_background(),
            Step::AskFlagged => ask_flagged_in_background(),
            Step::Question(agent) => {
                assert!(
                    self.app.tour_question(agent),
                    "question of {agent}: none waits"
                );
                pause = 1.0;
            }
            Step::Past(credential, details) => {
                assert!(
                    self.app.tour_past(credential, details),
                    "past decision about {credential}: not in History"
                );
                pause = 1.0;
            }
            Step::QuestionWindow(on) => {
                self.app.tour_question_window(on);
                pause = 1.0;
            }
            Step::BrainHost(state) => {
                assert!(
                    self.app.tour_brain_hosting(state),
                    "brain-host {state}: unknown state or locked vault"
                );
                pause = 1.0;
            }
            Step::Access => {
                let home = PathBuf::from(
                    std::env::var_os("APASSY_TOUR_HOME").expect("isolated tour home"),
                );
                let token = std::fs::read_to_string(home.join(TOKEN_FILE)).unwrap();
                let item = std::fs::read_to_string(home.join(ASK_ITEM_FILE))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let project = home.join("code/acme-billing");
                std::fs::create_dir_all(&project).unwrap();
                std::thread::spawn(move || {
                    let action = apassy::agent::wire::Action::RequestAccess {
                        item_id: item,
                        reason: "Read synthetic payout status. This text is supplied by the agent."
                            .into(),
                        cwd: Some(project.display().to_string()),
                        scope: Some(apassy::agent::wire::AccessScope {
                            action: apassy::agent::wire::AccessAction::Read,
                            hosts: vec!["api.stripe.com".into()],
                        }),
                    };
                    eprintln!(
                        "synthetic access: {:?}",
                        apassy::agent::client::send(
                            &apassy::agent::client::default_socket_path(),
                            token.trim(),
                            action
                        )
                    );
                });
            }
            Step::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
        }
        self.next_at = Instant::now() + Duration::from_secs_f64(pause);
    }
}

impl eframe::App for Tour {
    fn persist_egui_memory(&self) -> bool {
        false
    }

    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        self.app.on_exit(gl);
    }

    /// The app answers the owner command line here, also while the window is hidden.
    /// The tour advances here too, so a minimized window still takes its steps.
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.app.logic(ctx, frame);
        self.keep_copied(ctx);
        self.advance(ctx);
        ctx.request_repaint_after(Duration::from_millis(50));
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        self.app.clear_color(visuals)
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        // Test the application's response to a system theme without changing the
        // owner's appearance settings. The current product intentionally forces light.
        if let Ok(theme) = std::env::var("APASSY_TOUR_SYSTEM_THEME") {
            raw_input.system_theme = match theme.as_str() {
                "dark" => Some(egui::Theme::Dark),
                "light" => Some(egui::Theme::Light),
                _ => raw_input.system_theme,
            };
        }

        for event in &raw_input.events {
            if let egui::Event::Screenshot { image, .. } = event
                && let Some(name) = self.snapping.take()
            {
                let dir = std::env::var("APASSY_SNAP_DIR").unwrap_or_else(|_| ".".to_owned());
                let path = Path::new(&dir).join(format!("{name}.png"));
                write_png(&path, image);
                println!("SNAP {}", path.display());
                let _ = std::io::stdout().flush();
                self.next_at = Instant::now() + Duration::from_millis(200);
            }
        }
        raw_input.events.append(&mut self.events);
        // Events of this step wait one frame; then they go in.
        self.events.append(&mut self.next_frame);
    }

    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.app.ui(ui, frame);
        let ctx = ui.ctx().clone();
        self.keep_copied(&ctx);
    }
}
