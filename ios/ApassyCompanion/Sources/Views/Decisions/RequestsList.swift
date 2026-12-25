import SwiftUI

/// The surface and the margins of the screens of the Mac on Wi-Fi, as those of Requests. The rows are
/// cards of different heights, so this is a scroll view and not a `List`.
struct RequestsList<Content: View>: View {
    /// History can hold a thousand rows; the queue is short and keeps every card.
    var isLazy = false
    @ViewBuilder let content: () -> Content

    var body: some View {
        ScrollView {
            Group {
                if isLazy {
                    LazyVStack(alignment: .leading, spacing: 0) { content() }
                } else {
                    VStack(alignment: .leading, spacing: 12) { content() }
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 24)
            .frame(maxWidth: .infinity)
        }
        .r9SurfaceBackground()
    }
}

/// The one list of the Requests tab: the queue, then the history. The rows of the queue are cards of
/// different heights, so this is a scroll view and not a `List`. The queue is short and keeps every
/// card, with its answer in progress; the history is lazy.
struct RequestsFeedList<Queue: View, History: View>: View {
    @Binding var position: ScrollPosition
    /// A finger moves the list, or it still runs on.
    @Binding var isScrolling: Bool
    @ViewBuilder let queue: () -> Queue
    @ViewBuilder let history: () -> History

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                VStack(alignment: .leading, spacing: 12) { queue() }
                history()
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 24)
            .frame(maxWidth: .infinity)
        }
        .scrollPosition($position)
        .onScrollPhaseChange { _, phase in isScrolling = phase != .idle }
        // A page that opens while the list still runs on ends the movement without a last phase.
        .onDisappear { isScrolling = false }
        .coordinateSpace(.named("requests.list"))
        .r9SurfaceBackground()
    }
}

/// A state of the queue or of the history: a locked vault, a failed refresh, notifications that are off.
/// `action` is the one button of the row.
struct RequestsStatusCard<Action: View>: View {
    let symbol: String
    let title: String
    var text: String?
    @ViewBuilder let action: () -> Action
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12))
            : AnyLayout(HStackLayout(spacing: 12))
        R9Card {
            layout {
                Image(systemName: symbol)
                    .foregroundStyle(R9.mut)
                    .frame(minWidth: 24)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: title).font(.callout).foregroundStyle(R9.fg)
                    if let text, !text.isEmpty {
                        Text(verbatim: text).font(.footnote).foregroundStyle(R9.mut)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                action()
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
        }
    }
}

extension RequestsStatusCard where Action == EmptyView {
    init(symbol: String, title: String, text: String? = nil) {
        self.init(symbol: symbol, title: title, text: text) { EmptyView() }
    }
}

/// The small button of a status card: link text on a 44 pt target.
struct RequestsLinkButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.callout.weight(.medium))
            .foregroundStyle(R9.link)
            .frame(minWidth: 44, minHeight: 44)
            .contentShape(.rect)
            .opacity(configuration.isPressed ? 0.6 : 1)
    }
}

/// The filters that narrow the list now, each with a way to remove it. They stay visible when no
/// row matches.
struct RequestsFilterStrip: View {
    struct Filter: Identifiable {
        let name: String
        let remove: () -> Void
        var id: String { name }
    }

    let filters: [Filter]

    var body: some View {
        if !filters.isEmpty {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(filters) { filter in
                        Button(action: filter.remove) {
                            HStack(spacing: 6) {
                                Text(verbatim: filter.name).lineLimit(1)
                                Image(systemName: "xmark").font(.footnote.weight(.semibold))
                            }
                            .font(.subheadline)
                            .foregroundStyle(R9.link)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 34)
                            .background(R9.selection, in: .rect(cornerRadius: 9, style: .continuous))
                            .frame(minHeight: 44)
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Remove filter \(filter.name)")
                    }
                }
            }
        }
    }
}
