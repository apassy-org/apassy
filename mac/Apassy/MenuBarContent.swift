// Measurement only: a changed source file.
import AppKit
import ApassyMacKit
import SwiftUI

struct MenuBarLabel: View {
    let count: Int

    var body: some View {
        HStack(spacing: DS.s1) {
            MenuBarMark()
            if count > 0 { Text(count, format: .number).monospacedDigit() }
        }
        .accessibilityLabel(count == 0 ? "Apassy" : "Apassy, \(count) requests waiting")
    }
}
