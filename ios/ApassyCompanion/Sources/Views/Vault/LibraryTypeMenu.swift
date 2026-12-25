import SwiftUI

/// The type and the tag that narrow a list, as the name of the type.
struct LibraryTypeMenu: View {
    @Binding var filter: LibraryFilter
    let tags: [String]
    let offersFolders: Bool
    /// The number of rows for VoiceOver; nil: the list shows it.
    var count: Int?
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 16

    var body: some View {
        Menu {
            Picker("Type", selection: $filter.kind) {
                Text(LibraryFilter.Kind.all.label).tag(LibraryFilter.Kind.all)
                if offersFolders { option(.folders) }
                ForEach(R9TemplateFilter.allCases) { option(.items($0)) }
            }
            if !tags.isEmpty {
                Picker("Tag", selection: $filter.tag) {
                    Text("All tags").tag(String?.none)
                    ForEach(tags, id: \.self) { tag in
                        Label(tag, systemImage: "tag").tag(String?.some(tag))
                    }
                }
                .pickerStyle(.menu)
            }
        } label: {
            HStack(spacing: 6) {
                Text(label)
                    .font(.system(size: size, weight: .medium))
                    .lineLimit(1)
                Image(systemName: "chevron.down").font(.system(size: 9, weight: .semibold))
            }
            .foregroundStyle(filter.narrows ? R9.link : R9.fg)
            .frame(minHeight: 44)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Type")
        .accessibilityValue([label, count.map(Self.results)].compactMap { $0 }.joined(separator: ", "))
        .accessibilityIdentifier("library.type")
    }

    static func results(_ count: Int) -> String { count == 1 ? "1 result" : "\(count) results" }

    private var label: String {
        guard let tag = filter.tag else { return filter.kind.label }
        return filter.kind == .all ? tag : "\(filter.kind.label) · \(tag)"
    }

    private func option(_ kind: LibraryFilter.Kind) -> some View {
        Label(kind.label, systemImage: kind.symbol).tag(kind)
    }
}
