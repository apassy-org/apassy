import ApassyMacKit
import SwiftUI

struct RemoveAgentSheet: View {
    let name: String
    let message: String?
    let cancel: () -> Void
    let remove: () async -> Bool
    @State private var working = false
    @State private var failed = false

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Tile(icon: "square-terminal", size: DS.lead)
            Text("Remove \(name)?").font(.system(size: 13, weight: .semibold))
            Text("Its token stops working at once and its waiting requests are denied. Answers in projects stay, because they cover every agent there.")
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            if failed, let message {
                Text(message)
                    .font(.callout)
                    .foregroundStyle(Color.productionText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: DS.s2) {
                Button(action: cancel) {
                    Text("Cancel").frame(maxWidth: .infinity)
                }
                .keyboardShortcut(.cancelAction)
                Button(role: .destructive) {
                    working = true
                    failed = false
                    Task {
                        failed = !(await remove())
                        working = false
                    }
                } label: {
                    Text("Remove Agent").frame(maxWidth: .infinity)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            .disabled(working)
        }
        .padding(DS.s5)
        .frame(width: 280)
        .onKeyPress(.return) { .handled }
    }
}
