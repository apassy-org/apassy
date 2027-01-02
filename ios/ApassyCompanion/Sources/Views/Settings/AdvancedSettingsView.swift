import SwiftUI

/// The version of this build: "0.5.32", and "0.5.32 (1)" with the number of the build.
enum AppVersion {
    static var short: String { text("CFBundleShortVersionString") }
    static var full: String { "\(short) (\(text("CFBundleVersion")))" }

    private static func text(_ key: String) -> String { Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "?" }
}

/// Settings > Help and about: the support page, the versions, the privacy policy, the licenses, and the
/// demo.
struct AdvancedSettingsView: View {
    @Environment(RootModel.self) private var root

    var body: some View {
        R9Form {
            Section {
                Link("Support", destination: AppLinks.support)
                    .accessibilityIdentifier("settings.support")
                LabeledContent("Apassy", value: AppVersion.full)
                if let info = root.vault?.info {
                    LabeledContent("Vault core", value: "\(info.version), schema \(info.schema)")
                }
                Link("Privacy Policy", destination: AppLinks.privacyPolicy)
                    .accessibilityIdentifier("settings.privacyPolicy")
                NavigationLink("Licenses") { LicensesView() }
            } footer: {
                Text(
                    "The vault is encrypted on this iPhone with your passphrase. Apassy keeps no copy of the passphrase except behind Face ID, if you turn it on."
                )
            }
            Section {
                if root.isDemo {
                    Button("Leave demo") { root.leaveDemo() }
                } else {
                    Button("Try the demo") { root.tryDemo() }
                        .accessibilityIdentifier("settings.tryDemo")
                }
            } footer: {
                Text(
                    root.isDemo
                        ? "Nothing of the demo is kept."
                        : "Uses sample data only."
                )
            }
        }
        .navigationTitle("Help and about")
        .navigationBarTitleDisplayMode(.inline)
    }
}
