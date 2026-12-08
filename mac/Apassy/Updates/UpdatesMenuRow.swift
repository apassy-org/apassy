import ApassyMacKit
import SwiftUI

struct UpdatesMenuRow: View {
    @Environment(UpdatesModel.self) private var updates: UpdatesModel?
    @Environment(AppRouter.self) private var router: AppRouter?

    var body: some View {
        if let status = updates?.status, [.ready, .image, .available].contains(status.state) {
            MenuRow(action: { router?.openSettings(section: SettingsSection.updates.rawValue) }) {
                HStack(spacing: DS.s2) {
                    Icon(name: "badge-check")
                    Text(status.updateTitle)
                }
                .font(.callout)
            }
        }
    }
}
