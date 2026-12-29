import ApassyMacKit
import SwiftUI

struct LockedView: View {
    let model: SessionModel
    var automaticUnlock: Binding<AutomaticUnlock>?
    @Environment(SetupCodeInbox.self) private var setupCodes: SetupCodeInbox?

    var body: some View {
        GeometryReader { window in
            // The card is in the middle of the window, and scrolls when the window is too low for it.
            ScrollView {
                card
                    .frame(maxWidth: 380)
                    .padding(R9.inset)
                    .frame(maxWidth: .infinity, minHeight: window.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .background(R9.bg)
        .navigationTitle("All credentials")
    }

    private var card: some View {
        R9Card {
            HStack(spacing: DS.s3) {
                R9Identity(symbol: "lock", title: title, subtitle: subtitle)
                    .accessibilityAddTraits(.isHeader)
                if model.isLocking {
                    Spacer(minLength: 0)
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, R9.inset)
            if !model.isLocking {
                Rectangle().fill(R9.stroke).frame(height: 1)
                UnlockView(model: model, offersSyncedVaults: true, automaticUnlock: automaticUnlock)
                    .padding(R9.inset)
            }
        }
    }

    private var title: String {
        model.isLocking ? "Locking…" : "\(model.session?.vault?.name ?? "Vault") is locked"
    }

    private var subtitle: String {
        if model.isLocking { return "Sending the last changes." }
        if setupCodes?.isWaiting == true { return "Unlock to save the one-time code." }
        return "Agents’ requests wait until you unlock."
    }
}

#if DEBUG
#Preview("Locked vault · Light") {
    FixturePreview(state: .locked) { LockedView(model: $0) }
        .frame(width: DS.detailMin, height: 420)
        .preferredColorScheme(.light)
}

#Preview("Locked vault · Dark") {
    FixturePreview(state: .locked) { LockedView(model: $0) }
        .frame(width: DS.detailMin, height: 420)
        .preferredColorScheme(.dark)
}
#endif
