import ApassyCompanionKit
import SwiftUI

/// An access request of the Mac on Wi-Fi: this iPhone can only deny it.
struct RequestsAccessRow: View {
    let session: SessionModel
    let request: AccessRequest
    let hold: () -> Void
    let dismissReceipt: () -> Void
    @Binding var receipt: RequestsLocalReceipt
    @State private var tapGuard = AnswerGuard()

    private var agent: String { AgentName.display(request.agent) }

    var body: some View {
        R9Card {
            RequestsRowSummary(
                tile: .credential(request.itemName),
                title: request.itemName,
                requester: agent,
                project: CommandDisplay.folderTail(request.cwd),
                vault: nil,
                device: session.macName,
                opens: false
            ) {
                if !request.reason.isEmpty {
                    Text(verbatim: "The agent says: \(request.reason)").font(.body).foregroundStyle(R9.fg)
                }
                Label("Review access on Mac", systemImage: "desktopcomputer")
                    .font(.subheadline).foregroundStyle(R9.mut)
            }
            RequestsCardFooter {
                RequestsDenialFooter(receipt: receipt, macName: session.macName, done: dismissReceipt) {
                    Button("Deny", role: .destructive, action: deny)
                        .buttonStyle(R9SecondaryButtonStyle())
                        .disabled(!session.canDenyAccessFromList(request, now: .now))
                        .accessibilityLabel("Deny access to \(request.itemName) for \(agent)")
                }
            }
        }
        .onAppear { tapGuard.arm(now: .now) }
    }

    private func deny() {
        guard tapGuard.accepts(now: .now), session.canDenyAccessFromList(request, now: .now), receipt != .sending
        else { return }
        hold()
        receipt = .sending
        Task {
            do {
                try await session.denyAccessFromList(request)
                receipt = .denied
                AccessibilityNotification.Announcement("Access denied. Confirmed by \(session.macName).").post()
            } catch {
                receipt = .failed(error.localizedDescription)
                AccessibilityNotification.Announcement(error.localizedDescription).post()
            }
        }
    }
}
