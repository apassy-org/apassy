import SwiftUI

/// Settings, at the leading edge of the bar of each tab.
struct SettingsButton: View {
    let action: () -> Void

    var body: some View {
        Button("Settings", systemImage: "gearshape", action: action)
            // A bar gives its buttons the tint of the tabs.
            .tint(R9.fg)
    }
}
