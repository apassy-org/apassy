#if DEBUG
    import Foundation

    /// The data of the agreed design (R9): two open vaults, "Studio" and "Personal", and the locked
    /// "Family". The UI tests make their pictures of the design scenes with it. No value is real.
    extension PreviewVaultService {
        /// The vaults and the items that the scenes open.
        public enum DesignScenes {
            public static let studio = PreviewVaultService.vaultID
            public static let personal = "5a6b7c8d9e0f1a2b3c4d5e6f70819203"
            public static let family = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"

            static let atlas = "a1000000-0000-4000-8000-000000000001"
            static let atlasBilling = "a1000000-0000-4000-8000-000000000002"
            static let infrastructure = "a1000000-0000-4000-8000-000000000003"
            static let launch = "a1000000-0000-4000-8000-000000000004"
            static let research = "a1000000-0000-4000-8000-000000000005"
            static let billing = "b1000000-0000-4000-8000-000000000001"
            static let home = "b1000000-0000-4000-8000-000000000002"
            static let travel = "b1000000-0000-4000-8000-000000000003"
        }

        /// The service of the scenes, unlocked, with both vaults open.
        public init(designScenesAt now: Date) {
            self.init(empty: false, unlocked: true, vaultName: "Studio", syncSource: nil)
            let seconds = Int64(now.timeIntervalSince1970)
            store.vaults += [
                VaultEntry(
                    id: DesignScenes.personal, name: "Personal", relayURL: nil, teamID: nil, deviceID: nil,
                    addedAt: 1_791_000_001, syncSource: nil),
                VaultEntry(
                    id: DesignScenes.family, name: "Family", relayURL: nil, teamID: nil, deviceID: nil,
                    addedAt: 1_791_000_002, syncSource: nil),
            ]
            store.contents[DesignScenes.studio] = Self.studioContents(seconds)
            store.contents[DesignScenes.personal] = Self.personalContents(seconds)
            store.contents[DesignScenes.family] = PreviewVaultContents()
        }

        /// A sample with every folder that holds it, the minutes since its last use, and the day that it
        /// was added: 14 December 2026, or later.
        private struct Scene {
            let sample: Sample
            var folders: [String] = []
            let minutes: Int64
            var daysLater: Int64 = 0
        }

        private static func contents(
            _ scenes: [Scene], folders: [Folder], people: SharingConnect, now: Int64
        ) -> PreviewVaultContents {
            var contents = PreviewVaultContents()
            contents.status = SyncStatus(
                enabled: false, state: .ok, message: "On this iPhone only.", version: 1, lastSyncAt: nil,
                pushed: false, merged: nil)
            contents.organize.folders = folders
            contents.organize.sharing.connect = people
            for scene in scenes {
                let id = contents.nextID
                contents.add([scene.sample])
                contents.items[id]?.row.folder = scene.folders.first
                contents.items[id]?.row.folders = scene.folders
                contents.items[id]?.row.changedAt = now - scene.minutes * 60
                contents.items[id]?.row.usedAt = now - scene.minutes * 60
                // 14 December 2026.
                contents.items[id]?.row.addedAt = 1_797_249_600 + scene.daysLater * 86_400
            }
            return contents
        }

        private static func folder(_ uuid: String, _ name: String, in parent: String? = nil, at position: Int64) -> Folder {
            Folder(uuid: uuid, parent: parent, name: name, position: position, count: 0)
        }

        private typealias SampleField = (
            name: String, label: String, role: FieldRole, value: String, secret: Bool, custom: Bool
        )

        /// A custom detail with the stored name of the core.
        private static func detail(_ label: String, _ value: String, secret: Bool = false) -> SampleField {
            let hex = label.utf8.map { String(format: "%02x", $0) }.joined()
            return ("x_\(hex)", label, .other, value, secret, true)
        }

        private static func token(_ title: String, service: String, provider: String, env: String,
                                  _ environment: CredentialEnvironment) -> Sample {
            Sample(
                title: title, kind: .apiKey, tags: [], notes: "",
                fields: [
                    ("service", "Service", .service, service, false, false),
                    ("token", "Secret key", .token, "synthetic-\(service)-key", true, false),
                ], provider: provider, options: .init(envName: env, environment: environment, source: .owner))
        }

        private static func template(_ title: String, _ marker: String, _ main: String, _ fields: [SampleField]) -> Sample {
            Sample(
                title: title, kind: .custom, tags: [], notes: "",
                fields: [
                    ("service", "Service", .service, marker, false, false),
                    (main, main, .other, "synthetic protected value", true, false),
                ] + fields, options: .init(alwaysAsk: marker != "Wi-Fi"))
        }

        private static func studioContents(_ now: Int64) -> PreviewVaultContents {
            typealias ID = DesignScenes
            // The blob of an Ed25519 key in the OpenSSH form: two strings with their lengths.
            var blob = Data([0, 0, 0, 11])
            blob.append(contentsOf: "ssh-ed25519".utf8)
            blob.append(contentsOf: [0, 0, 0, 32])
            blob.append(contentsOf: (0..<32).map { UInt8($0) })
            let people = ["Alex Reed", "Ola Nowak", "Jan Lis", "Ewa Park"].enumerated().map { index, name in
                SharingPerson(
                    accountID: "acct-design-\(index)", name: name, role: index == 0 ? .owner : .member,
                    isMe: index == 0, fingerprint: "SYNTHETIC-\(index)")
            }
            return contents(
                [
                    Scene(
                        sample: token("Stripe · Payments", service: "stripe", provider: "Stripe", env: "STRIPE_SECRET_KEY", .production),
                        folders: [ID.atlasBilling, ID.launch], minutes: 4),
                    Scene(
                        sample: Sample(
                            title: "GitHub · Deploy bot", kind: .sshKey, tags: [], notes: "",
                            fields: [
                                ("public_key", "Public key", .publicKey, "ssh-ed25519 \(blob.base64EncodedString()) deploy-bot", false, false),
                                ("private_key", "Private key", .privateKey, "synthetic private key", true, false),
                                ("passphrase", "Passphrase", .keyPassphrase, "synthetic passphrase", true, false),
                            ], provider: "GitHub", options: .init(alwaysAsk: true)),
                        folders: [ID.atlas], minutes: 1),
                    Scene(
                        sample: Sample(
                            title: "Supabase · Analytics", kind: .database, tags: [], notes: "",
                            fields: [
                                ("password", "Database password", .password, "synthetic password", true, false),
                                detail("Service role key", "synthetic role key", secret: true),
                                detail("JWT secret", "synthetic jwt secret", secret: true),
                            ], provider: "Supabase",
                            options: .init(
                                envName: "DATABASE_PASSWORD", alwaysAsk: true, environment: .production, source: .owner)),
                        folders: [ID.infrastructure], minutes: 48),
                    Scene(
                        sample: token("Vercel · Preview builds", service: "vercel", provider: "Vercel", env: "VERCEL_TOKEN", .development),
                        folders: [ID.launch], minutes: 60, daysLater: 3),
                    Scene(
                        sample: token("Cloudflare · DNS", service: "cloudflare", provider: "Cloudflare", env: "CLOUDFLARE_API_TOKEN", .production),
                        folders: [ID.infrastructure], minutes: 90),
                    Scene(
                        sample: Sample(
                            title: "Linear · Team workspace", kind: .login, tags: [], notes: "",
                            fields: [
                                ("username", "Username", .username, "alex@example.invalid", false, false),
                                ("password", "Password", .password, "synthetic password", true, false),
                            ], provider: "Linear"),
                        folders: [ID.launch], minutes: 120, daysLater: 2),
                    Scene(
                        sample: token("Sentry · Error reports", service: "sentry", provider: "Sentry", env: "SENTRY_TOKEN", .staging),
                        folders: [ID.atlas], minutes: 150, daysLater: 1),
                    Scene(
                        sample: token("Stripe · Payments", service: "stripe", provider: "Stripe", env: "STRIPE_STAGING_KEY", .staging),
                        folders: [ID.atlasBilling], minutes: 200),
                ],
                folders: [
                    folder(ID.atlas, "Atlas", at: 0), folder(ID.atlasBilling, "Billing", in: ID.atlas, at: 0),
                    folder(ID.infrastructure, "Infrastructure", in: ID.atlas, at: 1),
                    folder(ID.launch, "Launch", at: 1), folder(ID.research, "Research", at: 2),
                ],
                people: SharingConnect(
                    state: .account, linksCheckedAt: now, vault: VaultShare(state: .owner, people: people)), now: now)
        }

        private static func personalContents(_ now: Int64) -> PreviewVaultContents {
            typealias ID = DesignScenes
            return contents(
                [
                    Scene(
                        sample: template(
                            "Travel card", "Payment card", "card_number",
                            [
                                detail("Issuer", "Atlas"), detail("Network", "Visa"), detail("Expiry", "2028-09"),
                                detail("Cardholder", "Alex Reed", secret: true), detail("Security code", "000", secret: true),
                            ]), folders: [ID.billing], minutes: 2),
                    Scene(
                        sample: template("Home handover", "Secure note", "note", []), folders: [ID.home], minutes: 7),
                    Scene(
                        sample: template(
                            "Passport", "Identity document", "document_number",
                            [
                                detail("Document type", "Passport"), detail("Full name", "Alex Reed", secret: true),
                                detail("Date of birth", "1990-01-01", secret: true), detail("Issuing country", "Poland"),
                                detail("Expires", "2031-06-21"),
                            ]), folders: [ID.travel], minutes: 24),
                    Scene(
                        sample: template(
                            "Travel insurance", "File", "file_data",
                            [
                                detail("File name", "travel-insurance.pdf", secret: true),
                                detail("Format", "PDF"), detail("Size", "1800000 bytes"),
                            ]), folders: [ID.travel], minutes: 32),
                    Scene(
                        sample: template(
                            "Everyday account", "Bank account", "account_number",
                            [detail("Bank", "Example Bank"), detail("Currency", "PLN")]), folders: [ID.billing],
                        minutes: 70),
                    Scene(
                        sample: template(
                            "Guest network", "Wi-Fi", "wifi_password", [detail("Network name", "Synthetic guest")]),
                        folders: [ID.home], minutes: 100),
                    Scene(
                        sample: token("Stripe · Payments", service: "stripe", provider: "Stripe", env: "STRIPE_TEST_KEY", .development),
                        folders: [ID.billing], minutes: 240),
                ],
                folders: [
                    folder(ID.billing, "Billing", at: 0), folder(ID.home, "Home", at: 1),
                    folder(ID.travel, "Travel", at: 2),
                ],
                people: SharingConnect(state: .account, linksCheckedAt: now, vault: VaultShare(state: .notShared)),
                now: now)
        }
    }
#endif
