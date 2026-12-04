import SwiftUI

/// Settings (⌘,): a window with a sidebar of sections, as System Settings.
struct SettingsView: View {
    var body: some View {
        ContentUnavailableView("Settings", systemImage: "gearshape")
            .frame(width: 720, height: 480)
    }
}
