import SwiftUI

/// Shared hierarchy of the cards in the queue: what is asked for, who asks, the time left, what the
/// card needs to say, and where it comes from. Unavailable context is never inferred.
struct RequestsRowSummary<Metadata: View>: View {
    let tile: DecisionTile
    let title: String
    let requester: String?
    let project: String?
    let vault: String?
    let device: String
    /// When the answer is too late; nil hides the time.
    var deadline: Date?
    /// The row opens a page.
    var opens = true
    @ViewBuilder let metadata: () -> Metadata
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if typeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        DecisionTileView(tile: tile)
                        Spacer(minLength: 8)
                        trailing
                    }
                    names
                }
            } else {
                HStack(alignment: .center, spacing: 12) {
                    DecisionTileView(tile: tile)
                    names
                    trailing
                }
            }
            metadata()
            Text(verbatim: vault.map { "\($0) · \(device)" } ?? device)
                .font(.footnote)
                .foregroundStyle(R9.mut)
                .accessibilityLabel(vault.map { "Vault \($0), asked on \(device)" } ?? "Asked on \(device)")
        }
        .multilineTextAlignment(.leading)
        .fixedSize(horizontal: false, vertical: true)
        .padding(.horizontal, R9.inset)
        .padding(.vertical, 16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var names: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: title).font(.headline).foregroundStyle(R9.fg)
            if let requester {
                Text(verbatim: [requester, project].compactMap { $0 }.joined(separator: " · "))
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var trailing: some View {
        HStack(spacing: 8) {
            if let deadline { DecisionClock(deadline: deadline) }
            if opens {
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(R9.mut)
                    .accessibilityHidden(true)
            }
        }
    }
}

/// The answers of a card in the queue, under a line and inside the card's margins.
struct RequestsCardFooter<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            DecisionDivider()
            VStack(alignment: .leading, spacing: 8) { content() }
                .padding(.horizontal, R9.inset)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
