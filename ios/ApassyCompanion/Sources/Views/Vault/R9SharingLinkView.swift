import ApassyVaultKit
import SwiftUI

/// One public link: the copy that it shows, who can open it, and the end of it. The link itself is
/// not on this iPhone's screen: this screen can only take access away.
struct R9SharingLinkView: View {
    let model: SharingModel
    let uuid: String
    @State private var confirming = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
            .navigationTitle("Public link")
            .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder
    private var content: some View {
        if let link = model.link(uuid), let info = model.info {
            details(link, info)
        } else if model.phase == .loading {
            ProgressView("Loading…")
        } else {
            ContentUnavailableView(
                "This link is gone", systemImage: "link",
                description: Text("It was revoked, or it does not show this any more."))
        }
    }

    private func details(_ link: SharedLink, _ info: SharingInfo) -> some View {
        List {
            Group {
                R9Identity(
                    symbol: link.root == .folder ? "folder" : "key.horizontal.fill", title: link.name,
                    subtitle: link.path?.joined(separator: " / ") ?? info.vaultName
                )
                .listRowSeparator(.hidden, edges: .top)
                R9SharingFact("State", link.isLive ? "Live" : SharingText.state(link))
                R9SharingFact(link.isLive ? "Expires" : "Expiry date", SharingText.moment(link.expiresAt))
                R9SharingFact("Copy from", SharingText.moment(link.createdAt))
                if link.addresses.isEmpty {
                    R9SharingFact("Who can open it", SharingText.audience(link))
                } else {
                    R9SharingFact(
                        "Who can open it",
                        link.addresses.map { AccessText.escaped($0) }.joined(separator: "\n"))
                }
                if link.oneTime { R9SharingFact("Limit", "Works once") }
                if let opens = link.opens {
                    R9SharingFact("Activity", SharingText.opens(opens))
                    if let last = link.lastOpenedAt { R9SharingFact("Last opened", SharingText.moment(last)) }
                }
                R9SharingNote([SharingText.copyNote(link)])
                revoke(link, info)
            }
            .r9DetailRow()
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .environment(\.defaultMinListRowHeight, R9.rowHeight)
        .refreshable { await model.load() }
        .confirmationDialog(
            "\(SharingText.revokeAction(link))?", isPresented: $confirming, titleVisibility: .visible
        ) {
            Button(SharingText.revokeAction(link), role: .destructive) { end(link) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("“\(link.name)”. \(SharingText.revokeMessage(link))")
        }
    }

    @ViewBuilder
    private func revoke(_ link: SharedLink, _ info: SharingInfo) -> some View {
        let refusal = SharingText.revokeRefusal(link, connect: info.connect)
        VStack(alignment: .leading, spacing: 12) {
            Button(role: .destructive) {
                confirming = true
            } label: {
                if model.revoking == link.uuid {
                    ProgressView().accessibilityLabel("Revoking the link")
                } else {
                    Text(SharingText.revokeAction(link))
                }
            }
            .buttonStyle(R9SecondaryButtonStyle())
            .disabled(refusal != nil || model.revoking != nil)
            if let refusal {
                Text(refusal)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !model.isChecking, info.connect.state == .offline || info.connect.state == .unavailable {
                Button("Try again") { Task { await model.load() } }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        }
        .padding(.vertical, 4)
        .listRowSeparator(.hidden, edges: .bottom)
    }

    private func end(_ link: SharedLink) {
        Task {
            guard await model.revoke(link) else { return }
            Toast.shared.show(link.isLive ? "Link revoked" : "Link removed")
            dismiss()
            await model.load()
        }
    }
}
