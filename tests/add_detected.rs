#![cfg(feature = "vault")]

//! Adding the credentials that the paste detection found (ADR 0025 §4): one
//! transaction for the item, the variable, the declaration with its sources and
//! provider, and the folder. Synthetic values only: a public prefix and `EXAMPLE0`
//! filler.

use apassy::contracts::CredentialKind;
use apassy::vault::detect::{Detected, detect};
use apassy::vault::{
    DeclarationSource, EnvDelivery, Environment, Field, ItemEventKind, ItemOrigin, OriginTool,
    Reversibility, RiskLevel, Scope, SecretValue, Vault, VaultErrorKind,
};
use tempfile::TempDir;

const PASS: &str = "synthetic-add-detected-pass";

fn fake(prefix: &str, len: usize) -> String {
    format!("{prefix}{}", &"EXAMPLE0".repeat(len / 8 + 1)[..len])
}

fn vault(dir: &TempDir) -> Vault {
    let mut vault = Vault::create(&dir.path().join("add.db"), PASS).expect("create");
    vault.unlock(PASS).expect("unlock");
    vault
}

fn one(text: &str) -> Detected {
    let mut found = detect(text);
    assert_eq!(found.len(), 1, "one credential in the text");
    found.remove(0)
}

fn event_kinds(vault: &Vault, id: u64) -> Vec<ItemEventKind> {
    let mut kinds: Vec<ItemEventKind> = vault
        .item_events(id, 50)
        .expect("events")
        .into_iter()
        .map(|event| event.kind)
        .collect();
    kinds.sort_by_key(|kind| kind.as_str());
    kinds
}

#[test]
fn a_single_key_is_one_item_with_variable_provider_declaration_and_sources() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let key = fake("sk-ant-api03-", 40);
    let detected = one(&key);
    let summary = vault.add_detected(&detected, None, None).expect("add");
    assert_eq!(summary.title, "Anthropic API key");
    assert_eq!(summary.kind, CredentialKind::ApiKey);
    assert_eq!(summary.revision, 1);
    assert_eq!(vault.reveal(summary.id, "token").unwrap().expose(), key);

    let binding = vault.env_binding(summary.id).unwrap().expect("a variable");
    assert_eq!(binding.env_name, "ANTHROPIC_API_KEY");
    assert_eq!(binding.field, "token");
    assert_eq!(
        binding.delivery,
        EnvDelivery::Placeholder(vec!["api.anthropic.com".to_owned()]),
        "a known provider starts with a placeholder for its hosts (ADR 0011)"
    );

    let declaration = vault.declaration(summary.id).unwrap().expect("declared");
    assert_eq!(declaration.environment, Environment::Production);
    assert_eq!(declaration.risk, RiskLevel::Medium);
    assert_eq!(declaration.environment, detected.environment);
    assert_eq!(declaration.scope, detected.scope);
    assert_eq!(declaration.reversibility, detected.reversibility);
    assert_eq!(
        vault.declaration_provider(summary.id).unwrap().as_deref(),
        Some("anthropic")
    );
    let sources = vault.declaration_sources(summary.id).unwrap();
    assert_eq!(sources.environment, DeclarationSource::Default);
    assert_eq!(sources.risk, DeclarationSource::Signal);
    assert_eq!(vault.item_folder(summary.id).unwrap(), None);
    assert_eq!(
        event_kinds(&vault, summary.id),
        [
            ItemEventKind::Created,
            ItemEventKind::Declaration,
            ItemEventKind::Variable
        ]
    );
}

#[test]
fn a_dotenv_file_with_four_lines_is_four_items() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let github = fake("ghp_", 36);
    let text = format!(
        "GITHUB_TOKEN={github}\n\
         DATABASE_PASSWORD=fake-pass-0000\n\
         DEV_API_TOKEN=plain-dev-0000\n\
         PATH=/opt/fake/bin\n"
    );
    let found = detect(&text);
    assert_eq!(found.len(), 4);
    let added = vault.add_detected_all(&found, None, None).expect("add");
    let titles: Vec<&str> = added.iter().map(|item| item.title.as_str()).collect();
    assert_eq!(
        titles,
        ["GitHub token", "Database Password", "Dev API Token", "Path"]
    );
    assert_eq!(vault.search("").unwrap().len(), 4);
    let variables: Vec<Option<String>> = added
        .iter()
        .map(|item| {
            vault
                .env_binding(item.id)
                .unwrap()
                .map(|binding| binding.env_name)
        })
        .collect();
    assert_eq!(
        variables,
        [
            Some("GITHUB_TOKEN".to_owned()),
            Some("DATABASE_PASSWORD".to_owned()),
            Some("DEV_API_TOKEN".to_owned()),
            None,
        ],
        "a reserved name gets no stored variable"
    );
    // A value without a provider goes to the process as it is.
    let password = vault.env_binding(added[1].id).unwrap().unwrap();
    assert_eq!(password.field, "database_password");
    assert_eq!(password.delivery, EnvDelivery::Value);
    assert_eq!(
        vault.declaration_sources(added[1].id).unwrap().environment,
        DeclarationSource::Default
    );
    let dev = vault.declaration(added[2].id).unwrap().unwrap();
    assert_eq!(dev.environment, Environment::Development);
    assert_eq!(
        vault.declaration_sources(added[2].id).unwrap().environment,
        DeclarationSource::Signal
    );
    // Without a stored name, the one secret field is delivered automatically.
    let path = vault.process_binding(added[3].id).unwrap().unwrap();
    assert_eq!(path.env_name, format!("APASSY_ITEM_{}", added[3].id));
}

#[test]
fn a_postgres_url_is_a_database_item_with_fields_and_the_url_variable() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let url = "postgresql://billing_rw:FAKE-pass@db.prod.acme.internal:5432/billing";
    let summary = vault.add_detected(&one(url), None, None).expect("add");
    assert_eq!(summary.title, "Billing database");
    assert_eq!(summary.kind, CredentialKind::Database);
    let details = vault.details(summary.id).unwrap();
    let fields: Vec<(&str, bool)> = details
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field.secret))
        .collect();
    assert_eq!(
        fields,
        [
            ("host", false),
            ("database", false),
            ("username", false),
            ("password", true),
            ("url", true),
        ]
    );
    assert_eq!(
        vault.reveal(summary.id, "host").unwrap().expose(),
        "db.prod.acme.internal:5432"
    );
    assert_eq!(
        vault.reveal(summary.id, "password").unwrap().expose(),
        "FAKE-pass"
    );
    let binding = vault.env_binding(summary.id).unwrap().unwrap();
    assert_eq!(binding.env_name, "DATABASE_URL");
    assert_eq!(binding.field, "url");
    assert_eq!(
        binding.delivery,
        EnvDelivery::Value,
        "a database is not HTTP"
    );
    assert_eq!(
        vault.declaration(summary.id).unwrap().unwrap().environment,
        Environment::Production
    );
    assert_eq!(
        vault.declaration_provider(summary.id).unwrap().as_deref(),
        Some("postgres")
    );
}

#[test]
fn a_loopback_url_is_stored_with_the_sensitive_defaults_and_default_sources() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    // A production database through a tunnel or a proxy has this shape too.
    let detected = one("DATABASE_URL=postgres://app:pw@127.0.0.1:5432/app");
    let summary = vault.add_detected(&detected, None, None).expect("add");
    let declaration = vault.declaration(summary.id).unwrap().expect("declared");
    assert_eq!(declaration.environment, Environment::Production);
    assert_eq!(declaration.risk, RiskLevel::High);
    assert_eq!(declaration.scope, Scope::Admin);
    assert_eq!(declaration.reversibility, Reversibility::Irreversible);
    let sources = vault.declaration_sources(summary.id).unwrap();
    for source in [
        sources.environment,
        sources.risk,
        sources.scope,
        sources.reversibility,
    ] {
        assert_eq!(source, DeclarationSource::Default);
    }
}

#[test]
fn an_uncertain_url_split_is_stored_as_one_secret() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let url = "postgres://app:Xk9Qz7#mQ2vL7@db.acme-corp.com:5432/app";
    let summary = vault.add_detected(&one(url), None, None).expect("add");
    assert_eq!(summary.title, "PostgreSQL database");
    assert_eq!(summary.kind, CredentialKind::Custom);
    let details = vault.details(summary.id).unwrap();
    let fields: Vec<(&str, bool)> = details
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field.secret))
        .collect();
    assert_eq!(fields, [("url", true)]);
    assert_eq!(vault.reveal(summary.id, "url").unwrap().expose(), url);
    let binding = vault.env_binding(summary.id).unwrap().unwrap();
    assert_eq!(binding.env_name, "DATABASE_URL");
    assert_eq!(binding.field, "url");
    assert_eq!(binding.delivery, EnvDelivery::Value);
}

#[test]
fn a_one_time_password_gets_no_variable() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let link = "otpauth://totp/Example:owner@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    let summary = vault.add_detected(&one(link), None, None).expect("add");
    assert_eq!(summary.kind, CredentialKind::Custom);
    assert_eq!(vault.env_binding(summary.id).unwrap(), None);
    assert_eq!(vault.process_binding(summary.id).unwrap(), None);
}

#[test]
fn a_folder_holds_the_new_items_and_a_missing_folder_adds_nothing() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let work = vault.create_folder(None, "Work").unwrap();
    let acme = vault.create_folder(Some(&work.uuid), "Acme").unwrap();
    let found = detect(&format!(
        "STRIPE_SECRET_KEY={}\nRESEND_API_KEY={}\n",
        fake("sk_test_", 24),
        fake("re_", 24)
    ));
    let added = vault
        .add_detected_all(&found, Some(&acme.uuid), None)
        .expect("add");
    for item in &added {
        assert_eq!(vault.item_folder(item.id).unwrap(), Some(acme.uuid.clone()));
        let moved = vault
            .item_events(item.id, 50)
            .unwrap()
            .into_iter()
            .find(|event| event.kind == ItemEventKind::Moved)
            .expect("a moved event");
        assert_eq!(moved.detail, "Work / Acme");
    }
    let mut in_acme = vault.items_in_folder(Some(&acme.uuid), false).unwrap();
    in_acme.sort_unstable();
    assert_eq!(in_acme, [added[0].id, added[1].id]);

    let missing = vault.add_detected(&found[0], Some("no-such-folder"), None);
    assert_eq!(missing.unwrap_err().kind(), VaultErrorKind::NotFound);
    assert_eq!(vault.search("").unwrap().len(), 2);
}

#[test]
fn a_title_that_exists_gets_a_number_and_a_used_variable_becomes_automatic() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let detected = one(&fake("sk-ant-api03-", 40));
    let first = vault.add_detected(&detected, None, None).unwrap();
    let second = vault.add_detected(&detected, None, None).unwrap();
    assert_eq!(first.title, "Anthropic API key");
    assert_eq!(second.title, "Anthropic API key 2");
    // Without regard to case, as the vault list.
    let mut upper = detected.clone();
    upper.title = "ANTHROPIC API KEY".to_owned();
    let third = vault.add_detected(&upper, None, None).unwrap();
    assert_eq!(third.title, "ANTHROPIC API KEY 3");

    assert_eq!(
        vault.env_binding(first.id).unwrap().unwrap().env_name,
        "ANTHROPIC_API_KEY"
    );
    let taken = vault.env_binding(second.id).unwrap().unwrap();
    assert_eq!(taken.env_name, format!("APASSY_ITEM_{}", second.id));
    assert!(matches!(taken.delivery, EnvDelivery::Placeholder(_)));

    // A title of the largest size (128 bytes) keeps the number within the limit, and
    // the base is cut on a character boundary.
    let mut long = detected.clone();
    long.title = "ł".repeat(64);
    let a = vault.add_detected(&long, None, None).unwrap();
    let b = vault.add_detected(&long, None, None).unwrap();
    assert_eq!(a.title.len(), 128);
    assert!(b.title.ends_with(" 2"), "{}", b.title);
    assert!(b.title.len() <= 128, "{}", b.title);
    assert_eq!(b.title, format!("{} 2", "ł".repeat(63)));
}

#[test]
fn no_secret_reaches_debug_output_errors_or_the_history() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let key = fake("sk_live_", 32);
    let text = format!(
        "STRIPE_SECRET_KEY={key}\nDATABASE_URL=postgres://app:FAKE-db-pass@db.example.com:5432/shop\n"
    );
    let found = detect(&text);
    let added = vault.add_detected_all(&found, None, None).unwrap();
    let origin = ItemOrigin {
        agent_id: 1,
        agent_name: "Synthetic agent".to_owned(),
        project_key: "synthetic".to_owned(),
        project_label: "Synthetic".to_owned(),
        tool: OriginTool::Save,
    };
    let mut bad = found[0].clone();
    bad.hosts = vec!["Not A Host".to_owned()];
    let error = vault.add_detected(&bad, None, Some(&origin)).unwrap_err();
    let mut output = format!("{found:?} {added:?} {vault:?} {error:?} {error} {bad:?}");
    for item in &added {
        for event in vault.item_events(item.id, 50).unwrap() {
            output.push_str(&event.detail);
        }
        output.push_str(&format!("{:?}", vault.env_binding(item.id).unwrap()));
        output.push_str(&format!("{:?}", vault.details(item.id).unwrap()));
    }
    for secret in [key.as_str(), "FAKE-db-pass"] {
        assert!(!output.contains(secret), "the output shows {secret}");
    }
}

#[test]
fn a_failing_step_rolls_back_the_whole_transaction() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let work = vault.create_folder(None, "Work").unwrap();
    let good = one(&fake("sk-ant-api03-", 40));

    // The binding step fails after the item and its fields are in.
    let mut bad_host = good.clone();
    bad_host.hosts = vec!["Not A Host".to_owned()];
    assert_eq!(
        vault
            .add_detected(&bad_host, Some(&work.uuid), None)
            .unwrap_err()
            .kind(),
        VaultErrorKind::InvalidInput
    );
    // A variable field that the item does not have.
    let mut bad_field = good.clone();
    bad_field.env_field = Some("missing".to_owned());
    assert!(vault.add_detected(&bad_field, None, None).is_err());
    // A provider that is not built in fails after the variable.
    let mut bad_provider = good.clone();
    bad_provider.provider = Some("no-such-provider".to_owned());
    assert!(vault.add_detected(&bad_provider, None, None).is_err());
    // A batch: the first item is complete, the second fails, so neither stays.
    let batch = [good.clone(), bad_host];
    assert!(
        vault
            .add_detected_all(&batch, Some(&work.uuid), None)
            .is_err()
    );

    assert!(vault.search("").unwrap().is_empty(), "no item stays");
    assert!(
        vault
            .items_in_folder(Some(&work.uuid), true)
            .unwrap()
            .is_empty()
    );
    // The variable is still free, and the title has no number.
    let summary = vault.add_detected(&good, None, None).unwrap();
    assert_eq!(summary.title, "Anthropic API key");
    assert_eq!(
        vault.env_binding(summary.id).unwrap().unwrap().env_name,
        "ANTHROPIC_API_KEY"
    );
    assert_eq!(
        event_kinds(&vault, summary.id),
        [
            ItemEventKind::Created,
            ItemEventKind::Declaration,
            ItemEventKind::Variable
        ],
        "no event of a rolled-back item"
    );
}

#[test]
fn an_agent_origin_is_accepted_and_a_locked_vault_refuses() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let origin = ItemOrigin {
        agent_id: 7,
        agent_name: "Synthetic agent".to_owned(),
        project_key: "/synthetic/project".to_owned(),
        project_label: "project".to_owned(),
        tool: OriginTool::Capture,
    };
    let detected = one(&fake("re_", 24));
    vault
        .add_detected(&detected, None, Some(&origin))
        .expect("add with an origin");
    vault.lock().unwrap();
    assert_eq!(
        vault
            .add_detected(&detected, None, None)
            .unwrap_err()
            .kind(),
        VaultErrorKind::Locked
    );
}

/// Providers whose main command-line tools do not trust the certificate of the run or
/// do not speak HTTPS with the secret (`gh`, `git`, the Stripe CLI, the Supabase CLI,
/// `pscale`) get the real value (docs/operations/agent-path.md §8b). The known hosts stay
/// recorded for the bouncer. Cloudflare keeps the placeholder: Wrangler works with it.
/// Signing providers (AWS, Google Cloud) also get the real value and keep their hosts.
#[test]
fn providers_of_cli_tools_get_the_real_value() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let cases = [
        (fake("ghp_", 36), "github"),
        (fake("github_pat_", 40), "github"),
        (fake("sk_live_", 24), "stripe"),
        (fake("sk_test_", 24), "stripe"),
        (fake("sbp_", 40), "supabase"),
        (fake("pscale_tkn_", 32), "planetscale"),
    ];
    for (text, provider) in cases {
        let detected = one(&text);
        assert_eq!(detected.provider.as_deref(), Some(provider), "{provider}");
        assert!(!detected.hosts.is_empty(), "{provider} keeps its hosts");
        let summary = vault.add_detected(&detected, None, None).expect("add");
        let binding = vault.env_binding(summary.id).unwrap().expect("a variable");
        assert_eq!(binding.delivery, EnvDelivery::Value, "{provider}");
        assert_eq!(
            vault.declaration_provider(summary.id).unwrap().as_deref(),
            Some(provider)
        );
        assert!(
            apassy::vault::providers::find(provider)
                .expect("built in")
                .real_value,
            "{provider}"
        );
    }
    // An HTTP API provider without such a CLI keeps the placeholder, and so does
    // Cloudflare, whose main CLI (Wrangler, Node.js) works with it.
    for text in [
        fake("sk-ant-api03-", 40),
        fake("re_", 24),
        format!("CLOUDFLARE_API_TOKEN={}", fake("", 40)),
    ] {
        let summary = vault.add_detected(&one(&text), None, None).expect("add");
        let binding = vault.env_binding(summary.id).unwrap().expect("a variable");
        assert!(
            matches!(binding.delivery, EnvDelivery::Placeholder(_)),
            "{text}"
        );
    }
    // Signing providers get the real value and keep their hosts.
    let secret = format!("AWS_SECRET_ACCESS_KEY={}", fake("", 40));
    let access = fake("AKIA", 12);
    let gcp_key = fake("AIza", 35);
    let gcp_json = r#"{"type":"service_account","project_id":"demo-project","private_key_id":"0000","client_email":"bot@demo-project.iam.gserviceaccount.com"}"#;
    let cases = [
        (secret.as_str(), "aws"),
        (access.as_str(), "aws"),
        (gcp_key.as_str(), "gcp"),
        (gcp_json, "gcp"),
    ];
    for (text, provider) in cases {
        let detected = one(text);
        assert_eq!(detected.provider.as_deref(), Some(provider), "{text}");
        // The detection still lists the hosts for the bouncer.
        assert!(!detected.hosts.is_empty(), "{text}");
        let summary = vault.add_detected(&detected, None, None).expect("add");
        let binding = vault.env_binding(summary.id).unwrap().expect("a variable");
        assert_eq!(binding.delivery, EnvDelivery::Value, "{text}");
        let stored = vault.declaration_provider(summary.id).unwrap();
        assert_eq!(stored.as_deref(), Some(provider));
        assert!(
            !apassy::vault::providers::known_hosts(provider).is_empty(),
            "the provider keeps its hosts"
        );
    }
}

/// S6-14: an AWS key id and its secret in one paste make one item with a source row.
/// While runs make no lease (A-H1) way C is off and the item is a static key: the
/// variable is `AWS_SECRET_ACCESS_KEY` ← `secret_access_key`, and a run adds
/// `AWS_ACCESS_KEY_ID` ← `access_key_id`.
#[test]
fn an_aws_pair_becomes_one_short_lived_item() {
    use apassy::vault::ShortLivedKind;
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let id = fake("AKIA", 16);
    let secret = fake("", 40);
    let texts = [
        format!("AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={secret}\n"),
        format!("export AWS_SECRET_ACCESS_KEY={secret}\nexport AWS_ACCESS_KEY_ID={id}\n"),
        format!("{id}\n{secret}"),
        format!("{secret} {id}"),
    ];
    for text in &texts {
        let detected = one(text);
        assert_eq!(detected.short_lived, Some(ShortLivedKind::AwsSts), "{text}");
        assert_eq!(detected.provider.as_deref(), Some("aws"));
        assert_eq!(detected.kind, CredentialKind::Custom);
        let names: Vec<(&str, bool)> = detected
            .fields
            .iter()
            .map(|field| (field.name.as_str(), field.secret))
            .collect();
        assert_eq!(
            names,
            [("access_key_id", false), ("secret_access_key", true)]
        );
        // No part of the secret is in the title or the result line; the line names
        // both variables of a run.
        let line = apassy::vault::detect::summary_line(&detected);
        assert!(!line.contains(&secret) && !detected.title.contains(&secret));
        assert!(
            line.contains("AWS_ACCESS_KEY_ID · AWS_SECRET_ACCESS_KEY"),
            "{line}"
        );

        let summary = vault.add_detected(&detected, None, None).expect("add");
        let row = vault
            .short_lived(summary.id)
            .unwrap()
            .expect("a source row");
        assert_eq!(row.kind, ShortLivedKind::AwsSts);
        assert_eq!(
            row.enabled,
            apassy::vault::LEASES_IN_RUNS,
            "way C waits for unit F"
        );
        assert!(!row.enabled);
        assert_eq!(row.settings_json, "{}");
        let binding = vault.env_binding(summary.id).unwrap().expect("a variable");
        assert_eq!(binding.field, "secret_access_key");
        assert_ne!(
            binding.env_name, "AWS_ACCESS_KEY_ID",
            "never the secret as the key id"
        );
        assert_eq!(binding.delivery, EnvDelivery::Value);
        // A run gets the key id too, from its own field.
        let extra = vault.run_extra_bindings(summary.id).expect("static form");
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].env_name, "AWS_ACCESS_KEY_ID");
        assert_eq!(extra[0].field, "access_key_id");
        assert_eq!(extra[0].delivery, EnvDelivery::Value);
        assert!(!vault.run_needs_lease(summary.id).unwrap());
        let source = vault.short_lived_source(summary.id).unwrap();
        assert_eq!(source.field("access_key_id").unwrap().expose(), id);
        // The owner can edit the item (a `Custom` item needs no `token` field).
        let revision = vault.details(summary.id).unwrap().summary.revision;
        let edited = vault
            .update(
                summary.id,
                revision,
                apassy::vault::ItemDraft {
                    title: "Synthetic AWS edited".to_owned(),
                    kind: CredentialKind::Custom,
                    notes: String::new(),
                    tags: Vec::new(),
                    fields: detected.fields.clone(),
                },
            )
            .expect("an edit of the source item");
        assert!(vault.short_lived_source(summary.id).is_ok());
        vault.delete(summary.id, edited.revision).unwrap();
    }
    // The pair takes the static variable of the secret.
    let summary = vault.add_detected(&one(&texts[0]), None, None).unwrap();
    assert_eq!(
        vault.env_binding(summary.id).unwrap().unwrap().env_name,
        "AWS_SECRET_ACCESS_KEY"
    );

    // A key id alone or a secret alone stays a static key; two pairs stay four items.
    for text in [id.clone(), format!("AWS_SECRET_ACCESS_KEY={secret}")] {
        assert_eq!(one(&text).short_lived, None, "{text}");
    }
    let other = fake("AKIA", 16).replace("EXAMPLE", "SAMPLES");
    let two = format!(
        "AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={secret}\nAWS_ACCESS_KEY_ID={other}\nAWS_SECRET_ACCESS_KEY={secret}\n"
    );
    let found = detect(&two);
    assert_eq!(found.len(), 4);
    assert!(found.iter().all(|detected| detected.short_lived.is_none()));
    // A temporary key (`ASIA`) is not a source.
    let temporary = format!(
        "AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={secret}\n",
        fake("ASIA", 16)
    );
    assert!(detect(&temporary).iter().all(|d| d.short_lived.is_none()));
}

/// S6-14: a service-account key JSON with its private key and token URI makes one item
/// with a source row. While runs make no lease (A-H1) way C is off, and the key JSON has
/// the static delivery of a pasted key JSON before unit D (the variable of the `gcp`
/// pack, the real value), never `CLOUDSDK_AUTH_ACCESS_TOKEN`. A JSON without them stays
/// the static key it was.
#[test]
fn a_service_account_json_becomes_a_short_lived_item() {
    use apassy::vault::ShortLivedKind;
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let key = r#"{"type":"service_account","project_id":"demo-project","private_key_id":"0000","private_key":"-----BEGIN PRIVATE KEY-----\nU1lOVEhFVElD\n-----END PRIVATE KEY-----\n","client_email":"bot@demo-project.iam.gserviceaccount.com","token_uri":"https://oauth2.googleapis.com/token"}"#;
    let detected = one(key);
    assert_eq!(
        detected.short_lived,
        Some(ShortLivedKind::GoogleServiceAccount)
    );
    assert_eq!(detected.kind, CredentialKind::Custom);
    assert_eq!(detected.provider.as_deref(), Some("gcp"));
    let partial = r#"{"type":"service_account","project_id":"demo-project","private_key_id":"0000","client_email":"bot@demo-project.iam.gserviceaccount.com"}"#;
    // The variable of a pasted key JSON before unit D.
    assert_eq!(detected.env_name, one(partial).env_name);
    assert_eq!(
        detected.env_name.as_deref(),
        Some(apassy::vault::GOOGLE_KEY_VARIABLE)
    );
    assert_eq!(detected.fields.len(), 1);
    assert_eq!(detected.fields[0].name, "key_json");
    assert!(detected.fields[0].secret);
    assert!(!detected.title.contains("PRIVATE KEY"));
    let summary = vault.add_detected(&detected, None, None).expect("add");
    let row = vault
        .short_lived(summary.id)
        .unwrap()
        .expect("a source row");
    assert_eq!(row.kind, ShortLivedKind::GoogleServiceAccount);
    assert!(!row.enabled, "way C waits for unit F");
    let binding = vault.env_binding(summary.id).unwrap().unwrap();
    assert_eq!(binding.env_name, "GOOGLE_API_KEY");
    assert_eq!(binding.field, "key_json");
    assert_eq!(binding.delivery, EnvDelivery::Value);
    assert!(vault.run_extra_bindings(summary.id).unwrap().is_empty());
    assert_eq!(
        vault
            .short_lived_source(summary.id)
            .unwrap()
            .field("key_json")
            .unwrap()
            .expose(),
        key
    );
    let revision = vault.details(summary.id).unwrap().summary.revision;
    vault
        .update(
            summary.id,
            revision,
            apassy::vault::ItemDraft {
                title: "Synthetic service account".to_owned(),
                kind: CredentialKind::Custom,
                notes: String::new(),
                tags: Vec::new(),
                fields: detected.fields.clone(),
            },
        )
        .expect("an edit of the source item");
    assert!(vault.short_lived_source(summary.id).is_ok());

    assert_eq!(one(partial).short_lived, None);
}

/// A-H1 (c) and (d): with way C on, a run of the source fails with `lease_failed`
/// (no fallback to the long-lived key) while runs make no lease. "Stop temporary
/// credentials" gives the static form: a binding in the layout of a lease
/// (`AWS_ACCESS_KEY_ID` or `CLOUDSDK_AUTH_ACCESS_TOKEN` for the long-lived secret)
/// becomes `AWS_SECRET_ACCESS_KEY` or `GOOGLE_API_KEY`, and a binding that the owner chose
/// stays. A static source bound in the layout of a lease is refused, not delivered.
#[test]
fn stopping_temporary_credentials_gives_the_static_variables() {
    use apassy::vault::RunBindingError;
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let aws = vault
        .add_detected(
            &one(&format!(
                "AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\n",
                fake("AKIA", 16),
                fake("", 40)
            )),
            None,
            None,
        )
        .unwrap()
        .id;
    let key = r#"{"type":"service_account","project_id":"demo-project","private_key_id":"0000","private_key":"-----BEGIN PRIVATE KEY-----\nU1lOVEhFVElD\n-----END PRIVATE KEY-----\n","client_email":"bot@demo-project.iam.gserviceaccount.com","token_uri":"https://oauth2.googleapis.com/token"}"#;
    let google = vault.add_detected(&one(key), None, None).unwrap().id;
    for (item, lease_name, field, static_name) in [
        (
            aws,
            "AWS_ACCESS_KEY_ID",
            "secret_access_key",
            "AWS_SECRET_ACCESS_KEY",
        ),
        (
            google,
            "CLOUDSDK_AUTH_ACCESS_TOKEN",
            "key_json",
            "GOOGLE_API_KEY",
        ),
    ] {
        // Way C on: no lease in runs, and no long-lived value instead.
        vault
            .set_short_lived_enabled(item, true, 1_700_000_000)
            .unwrap();
        assert!(vault.run_needs_lease(item).unwrap());
        let error = vault.run_extra_bindings(item).unwrap_err();
        assert_eq!(error, RunBindingError::LeaseFailed);
        assert_eq!(error.code(), "lease_failed");
        assert!(error.message(item).contains("not given instead"));
        // The layout of a lease (the binding that detection gives with leases).
        vault
            .set_env_binding_with(item, lease_name, field, &EnvDelivery::Value)
            .unwrap();
        assert_eq!(
            vault.run_extra_bindings(item).unwrap_err(),
            RunBindingError::LeaseFailed
        );
        // Stop: the static form, with a history event.
        vault
            .set_short_lived_enabled(item, false, 1_700_000_100)
            .unwrap();
        let binding = vault.env_binding(item).unwrap().unwrap();
        assert_eq!(binding.env_name, static_name);
        assert_eq!(binding.field, field);
        assert_eq!(binding.delivery, EnvDelivery::Value);
        assert!(event_kinds(&vault, item).contains(&ItemEventKind::Variable));
        assert!(!vault.run_needs_lease(item).unwrap());
        assert!(vault.run_extra_bindings(item).is_ok());
        // A static source bound in the layout of a lease again is refused.
        vault
            .set_env_binding_with(item, lease_name, field, &EnvDelivery::Value)
            .unwrap();
        assert!(matches!(
            vault.run_extra_bindings(item).unwrap_err(),
            RunBindingError::NeedsField(_)
        ));
        // A name that the owner chose stays through on and off.
        let chosen = format!("OWNER_CHOSEN_{item}");
        vault
            .set_env_binding_with(item, &chosen, field, &EnvDelivery::Value)
            .unwrap();
        vault
            .set_short_lived_enabled(item, true, 1_700_000_200)
            .unwrap();
        vault
            .set_short_lived_enabled(item, false, 1_700_000_300)
            .unwrap();
        assert_eq!(vault.env_binding(item).unwrap().unwrap().env_name, chosen);
    }
    let extra = vault.run_extra_bindings(aws).unwrap();
    assert_eq!(extra[0].env_name, "AWS_ACCESS_KEY_ID");
    assert_eq!(extra[0].field, "access_key_id");
    assert!(vault.run_extra_bindings(google).unwrap().is_empty());
}

/// Only a draft of the owner can hold a file with long contents (`file_item`). A detected
/// item with the marker of a file keeps the ordinary limit, also from an agent.
#[test]
fn a_detected_item_with_the_marker_of_a_file_keeps_the_ordinary_limit() {
    let dir = TempDir::new().unwrap();
    let mut vault = vault(&dir);
    let file = |contents: String| {
        let field = |name: &str, value: String, secret| Field {
            name: name.to_owned(),
            value: SecretValue::new(value),
            secret,
        };
        let mut detected = one(&fake("sk-ant-api03-", 40));
        detected.kind = CredentialKind::Custom;
        detected.provider = None;
        detected.env_name = None;
        detected.env_field = None;
        detected.hosts.clear();
        detected.fields = vec![
            field("service", "File".to_owned(), false),
            field("file_data", contents, true),
        ];
        detected
    };
    // Valid Base64: 64 KiB exactly, and four characters more.
    let refused = vault
        .add_detected(&file("QUJD".repeat(16_385)), None, None)
        .unwrap_err();
    assert_eq!(refused.kind(), VaultErrorKind::InvalidInput);
    assert!(vault.search("").unwrap().is_empty());
    vault
        .add_detected(&file("QUJD".repeat(16_384)), None, None)
        .expect("an ordinary value");
}
