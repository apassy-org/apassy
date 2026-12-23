import ApassyMacKit
import SwiftUI

/// The line between two parts of the request panel.
struct R9RequestDivider: View {
    var inset: CGFloat = 0

    var body: some View {
        Rectangle().fill(R9.stroke).frame(height: 1)
            .padding(.horizontal, inset)
            .accessibilityHidden(true)
    }
}

/// The time until a request expires. VoiceOver reads the clock time, not each second.
struct R9RequestTimer: View {
    let deadline: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let seconds = max(0, Int(ceil(deadline.timeIntervalSince(context.date))))
            HStack(spacing: DS.s1) {
                Image(systemName: "clock").font(.system(size: 13))
                Text(verbatim: "\(seconds / 60):\(String(format: "%02d", seconds % 60))")
                    .font(.system(size: 13))
                    .monospacedDigit()
            }
            .foregroundStyle(seconds <= 30 ? R9.warn : R9.mut)
        }
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Expires at \(deadline.formatted(date: .omitted, time: .shortened))")
    }
}

/// The top bar of the request panel: the Mac that asks, the place in the queue, and the time left.
struct R9RequestPanelHeader: View {
    /// The name of the other Mac. Nil for a request on this Mac.
    let device: String?
    let queue: String?
    let deadline: Date?
    /// Nil when the owner cannot put the request off.
    let later: (() -> Void)?

    var body: some View {
        HStack(spacing: DS.s2) {
            HStack(spacing: DS.s2) {
                MenuBarMark()
                    .foregroundStyle(R9.link)
                    .frame(width: DS.s6, height: DS.s6)
                    .background(R9.selection, in: RoundedRectangle(cornerRadius: DS.rMd, style: .continuous))
                Text("Apassy")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(R9.fg)
                    .fixedSize()
                Text(verbatim: "· \(device ?? "This Mac")")
                    .font(.system(size: 15))
                    .foregroundStyle(R9.mut)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(device ?? "This Mac")
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(device.map { "Request from \($0)" } ?? "Request on this Mac")
            Spacer(minLength: DS.s2)
            if let queue {
                Text(verbatim: queue)
                    .font(.system(size: 13))
                    .monospacedDigit()
                    .foregroundStyle(R9.mut)
                    .fixedSize()
                    .accessibilityLabel("Request \(queue)")
            }
            if let deadline { R9RequestTimer(deadline: deadline) }
            if let later { IconButton(icon: "x", label: "Later (Esc)", action: later) }
        }
        .padding(.leading, R9.inset)
        .padding(.trailing, later == nil ? R9.inset : DS.s3)
        .frame(minHeight: R9.headerHeight)
        .overlay(alignment: .bottom) { R9RequestDivider() }
    }
}

/// Who asks and for what, the question, and one line of facts.
struct R9RequestSubject: View {
    let icon: String
    /// The icon of the credential, after the icon of the agent.
    var target: String?
    let title: String
    var facts: [String] = []
    var production = false
    /// The complete facts, when the line shows only some of them.
    var help = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: DS.s3) {
                tile(icon, fill: R9.selection, ink: R9.link)
                if let target {
                    HStack(spacing: DS.s1) {
                        ForEach(0..<3, id: \.self) { _ in Circle().fill(R9.mut).frame(width: 4, height: 4) }
                    }
                    tile(target, fill: R9.raised, ink: R9.fg)
                }
            }
            .accessibilityHidden(true)
            Text(verbatim: title)
                .font(.system(size: 20, weight: .semibold))
                .tracking(-0.3)
                .foregroundStyle(R9.fg)
                .lineLimit(4)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, DS.s3)
                .help(title)
                .accessibilityAddTraits(.isHeader)
            if let line {
                line
                    .font(.system(size: 14))
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, DS.s1_5)
                    .help(help)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var line: Text? {
        let text = facts.filter { !$0.isEmpty }.joined(separator: " · ")
        let plain = Text(verbatim: text).foregroundStyle(R9.mut)
        guard production else { return text.isEmpty ? nil : plain }
        let mark = Text(verbatim: "Production").fontWeight(.medium).foregroundStyle(R9.warn)
        if text.isEmpty { return mark }
        return Text("\(plain)\(Text(verbatim: " · ").foregroundStyle(R9.mut))\(mark)")
    }

    private func tile(_ icon: String, fill: Color, ink: Color) -> some View {
        RoundedRectangle(cornerRadius: 10, style: .continuous)
            .fill(fill)
            .frame(width: DS.lead, height: DS.lead)
            .overlay { Icon(name: icon, size: 22).foregroundStyle(ink) }
    }
}

/// A risk that the owner must see before the answer.
struct R9RequestAlarm: View {
    let title: String
    var text = ""
    var isDanger = false

    var body: some View {
        let tint = isDanger ? R9.bad : R9.warn
        HStack(alignment: .top, spacing: DS.s3) {
            Icon(name: "triangle-alert", size: 18).foregroundStyle(tint)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(verbatim: title).font(.system(size: 14, weight: .semibold)).foregroundStyle(tint)
                if !text.isEmpty {
                    Text(verbatim: text).font(.system(size: 13)).foregroundStyle(R9.fg)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(DS.s3)
        .background(
            isDanger ? R9.dangerBg : R9.warningBg,
            in: RoundedRectangle(cornerRadius: 11, style: .continuous)
        )
        .accessibilityElement(children: .combine)
    }
}

/// The complete command. A long command scrolls; no part of it is cut without a hint.
struct R9RequestCommand: View {
    let command: String

    private static let maxHeight: CGFloat = 132
    @State private var height: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            HStack(alignment: .top, spacing: DS.s2) {
                Icon(name: "square-terminal").foregroundStyle(R9.mut)
                ScrollView {
                    Text(verbatim: command)
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(R9.mut)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height = $0 }
                }
                .defaultScrollAnchor(.top)
                .scrollBounceBehavior(.basedOnSize)
                .frame(height: min(max(height, DS.s4), Self.maxHeight))
                .accessibilityLabel("Command")
            }
            if height > Self.maxHeight {
                Text("Scroll to see the whole command.")
                    .font(.system(size: 12))
                    .foregroundStyle(R9.mut)
                    .padding(.leading, DS.icon + DS.s2)
            }
        }
    }
}

/// The last part of the panel. The answers and each owner check have the same place.
struct R9RequestActionBar<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        content
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s3)
            .frame(maxWidth: .infinity, minHeight: DS.tray)
            .overlay(alignment: .top) { R9RequestDivider() }
    }
}

/// The result of a request, or why it ended.
struct R9RequestResult: View {
    let icon: String
    let title: String
    var subtitle: String?
    var tint: Color?

    var body: some View {
        HStack(spacing: DS.s3) {
            Icon(name: icon, size: 22)
                .foregroundStyle(tint ?? R9.mut)
                .frame(width: DS.lead, height: DS.lead)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(verbatim: title).font(.system(size: 14, weight: .semibold)).foregroundStyle(R9.fg)
                if let subtitle {
                    Text(verbatim: subtitle).font(.system(size: 13)).foregroundStyle(R9.mut)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }
}

/// Ignores clicks on Allow for a moment after the button appears.
///
/// Allow appears where Deny was when an automatic Touch ID check ends, so a click that was meant
/// for Deny could land on it. The keyboard and VoiceOver do not wait.
struct R9RequestAllowGuard: ViewModifier {
    @State private var takesClicks = false

    func body(content: Content) -> some View {
        content
            .allowsHitTesting(takesClicks)
            .task {
                try? await Task.sleep(for: .milliseconds(500))
                takesClicks = true
            }
    }
}
