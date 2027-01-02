import ApassyVaultKit
import AuthenticationServices
import SwiftUI

/// Settings > AutoFill: whether iOS uses Apassy in Safari and in apps, and the way to turn it on.
struct AutoFillSettingsView: View {
    @Environment(RootModel.self) private var root
    @Environment(\.scenePhase) private var scenePhase
    /// Nil until iOS answered.
    @State private var isOn: Bool?
    @State private var problem: String?

    var body: some View {
        R9Form {
            if root.isDemo {
                // The demo gives iOS no item, so there is nothing to set up.
                Section {
                    LabeledContent("Use Apassy in apps and Safari", value: "Unavailable")
                    SettingsNote("Not available in the demo. Other apps never see the sample items.")
                }
            } else {
                Section {
                    LabeledContent("Use Apassy in apps and Safari", value: SettingsStatus.autoFill(isOn))
                    SettingsNote("Fills passwords, codes and passkeys.")
                    Button {
                        open()
                    } label: {
                        R9ButtonLabel("Open AutoFill settings", symbol: "gear")
                    }
                    if let problem { SettingsNote(problem, color: R9.bad) }
                } footer: {
                    Text("Using a credential requires an owner check with device authentication or the vault passphrase.")
                }
            }
        }
        .navigationTitle("AutoFill")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: scenePhase) { if !root.isDemo { isOn = await Self.isOn() } }
    }

    static func isOn() async -> Bool { await ASCredentialIdentityStore.shared.state().isEnabled }

    private func open() {
        Task {
            do {
                try await ASSettingsHelper.openCredentialProviderAppSettings()
            } catch {
                problem =
                    "AutoFill settings could not open. Open Settings > General > AutoFill & Passwords and turn on Apassy."
            }
        }
    }
}

/// Settings > Notifications: the alerts of the requests, as they work now.
struct NotificationsSettingsView: View {
    @Environment(RootModel.self) private var root

    var body: some View {
        R9Form {
            if let questions = root.questions {
                RequestsNotificationSettings(model: questions, showsHeader: false)
                if !root.isDemo, NotificationsLook.of(questions.notificationStatus).needsConnection {
                    Section {
                        NavigationLink("Devices and requests", value: SettingsView.Page.devices)
                            .accessibilityIdentifier("notifications.devices")
                    }
                }
            } else {
                Section { Text("Add a vault to get notifications.").foregroundStyle(R9.mut) }
            }
        }
        .navigationTitle("Notifications")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: Apassy Connect row
// Plan s7 section 6 (App Store Review Guideline 3.1): this block shows text only. No Button, Link,
// NavigationLink, menu, gesture, URL, price, or currency; `ConnectPlanRowTests` reads this block of
// the source and fails on any of them. The texts come from `ConnectPlanRow` (VaultText.swift).

/// The plan of Settings > Apassy Connect: the plan of the account of this iPhone ("Connect Personal ·
/// renews 3 Dec 2026", …) and "Managed in Apassy on your Mac", as text.
struct ConnectPlanSection: View {
    /// The Connect status of this iPhone (`connect_status`), nil until it is known.
    let status: ConnectStatus?
    /// The last `connect_status` failed.
    let failed: Bool

    var body: some View {
        let content = ConnectPlanRow.content(status, failed: failed)
        Section {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: content.value)
                ForEach(content.lines, id: \.self) { line in
                    Text(verbatim: line)
                        .font(.footnote)
                        .foregroundStyle(R9.mut)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("connect.plan")
        } header: {
            R9SectionHeader("Plan")
        }
    }
}

// MARK: End of the Apassy Connect row
