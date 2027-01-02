import ApassyVaultKit
import SwiftUI

#if DEBUG && targetEnvironment(simulator)

    extension View {
        /// A development aid of the Simulator: with `-ApassyPreviewVault -ApassyPreviewSync
        /// offline|needs_passphrase|stale_copy|forked_copy|removed|damaged|error`, the sync of the preview
        /// vault stays in that state (`PreviewVaultService.setSyncState`). No value is real.
        func syncPreviewSeed(_ vault: VaultModel) -> some View {
            task {
                guard let name = UserDefaults.standard.string(forKey: "ApassyPreviewSync"),
                    let state = SyncStatus.State(rawValue: name),
                    let preview = vault.service as? PreviewVaultService
                else { return }
                await preview.setSyncState(state)
                await vault.refreshInfo()
                await vault.syncNow()
            }
        }
    }

    /// `-ApassyPreviewNotifications denied|failed`: what iOS says about the notifications of Apassy, in
    /// place of the answer of the Simulator.
    enum NotificationsPreview: String {
        case denied
        case failed

        static let current = UserDefaults.standard.string(forKey: "ApassyPreviewNotifications")
            .flatMap(NotificationsPreview.init)
    }

#endif
