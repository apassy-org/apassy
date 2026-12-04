import ApassyMacKit
import SwiftUI

struct RemoveAgentSheet: View {
    let name: String
    let cancel: () -> Void
    let remove: () async -> Void
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s4) {
            Text("Remove \(name)?").font(.title2.bold())
            Text("Its token stops working at once and its waiting requests are denied. Answers in projects stay, because they cover every agent there.")
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Cancel", action: cancel)
                    .keyboardShortcut(.cancelAction)
                Button("Remove Agent", role: .destructive) {
                    working = true
                    Task {
                        await remove()
                        working = false
                    }
                }
                .buttonStyle(.bordered)
            }
            .disabled(working)
        }
        .padding(DS.s5)
        .frame(width: DS.sheet)
        .onKeyPress(.return) { .handled }
    }
}
