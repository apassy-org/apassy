import SwiftUI

/// The type that narrows a list, as its name.
struct LibraryTypeMenu: View {
    @Binding var filter: LibraryFilter
    let offersFolders: Bool
    /// The number of rows for VoiceOver; nil: the list shows it.
    var count: Int?

    var body: some View {
        Menu {
            Picker("Type", selection: $filter.kind) {
                Text(LibraryFilter.Kind.all.label).tag(LibraryFilter.Kind.all)
                if offersFolders { option(.folders) }
                ForEach(R9TemplateFilter.allCases) { option(.items($0)) }
            }
        } label: {
            LibraryMenuLabel(text: filter.kind.label, narrows: filter.kind != .all)
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Type")
        .accessibilityValue([filter.kind.label, count.map(Self.results)].compactMap { $0 }.joined(separator: ", "))
        .accessibilityIdentifier("library.type")
    }

    static func results(_ count: Int) -> String { count == 1 ? "1 result" : "\(count) results" }

    private func option(_ kind: LibraryFilter.Kind) -> some View {
        Label(kind.label, systemImage: kind.symbol).tag(kind)
    }
}

/// The tag that narrows a list. Nothing in a vault without tags.
struct LibraryTagMenu: View {
    @Binding var filter: LibraryFilter
    let tags: [String]

    var body: some View {
        if !tags.isEmpty || filter.tag != nil {
            Menu {
                Picker("Tag", selection: $filter.tag) {
                    Text("All tags").tag(String?.none)
                    ForEach(tags, id: \.self) { Text($0).tag(String?.some($0)) }
                }
            } label: {
                LibraryMenuLabel(text: filter.tag ?? "All tags", narrows: filter.tag != nil)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Tag")
            .accessibilityValue(filter.tag ?? "All tags")
            .accessibilityIdentifier("library.tag")
        }
    }
}

private struct LibraryMenuLabel: View {
    let text: String
    /// The choice hides some rows.
    let narrows: Bool
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 16

    var body: some View {
        HStack(spacing: 6) {
            Text(text)
                .font(.system(size: size, weight: .medium))
                .lineLimit(typeSize.isAccessibilitySize ? nil : 1)
                .multilineTextAlignment(.leading)
            Image(systemName: "chevron.down").font(.system(size: 9, weight: .semibold))
        }
        .foregroundStyle(narrows ? R9.link : R9.fg)
        .frame(minHeight: 44)
        .contentShape(.rect)
    }
}
