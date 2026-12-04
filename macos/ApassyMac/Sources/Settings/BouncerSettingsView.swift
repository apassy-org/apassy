import SwiftUI

/// Settings > Bouncer: the bouncer brain, calibration, and learning.
struct BouncerSettingsView: View {
    var body: some View {
        ContentUnavailableView("Coming Next", systemImage: "checkmark.shield",
                               description: Text("The bouncer brain and its learning move here next."))
    }
}
