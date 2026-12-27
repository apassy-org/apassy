import SwiftUI

/// The agent, a key, or the destinations of a request: a mark, the names, and a short note.
struct RequestPartyRow<Mark: View>: View {
    let names: [String]
    let note: String
    var isRisk = false
    @ViewBuilder let mark: Mark

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                mark
                VStack(alignment: .leading, spacing: 1) {
                    ForEach(Array(names.enumerated()), id: \.offset) { _, name in
                        Text(verbatim: name).font(.body.weight(.semibold)).foregroundStyle(R9.fg)
                    }
                    if !note.isEmpty {
                        Text(verbatim: note).font(.subheadline).foregroundStyle(isRisk ? R9.warn : R9.mut)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, 10)
            .frame(minHeight: R9.listRowHeight)
            DecisionDivider()
        }
        .accessibilityElement(children: .combine)
    }
}
