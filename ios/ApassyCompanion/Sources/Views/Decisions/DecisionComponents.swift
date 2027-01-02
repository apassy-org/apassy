import ApassyVaultKit
import LocalAuthentication
import SwiftUI

// The parts of a decision card in design system 0.9 (screens 15 and 16): the Mac and the time left
// in the navigation bar, the agent and the credential, a warning when there is one, the facts, and
// the answers at a fixed place. Every request of an agent uses them, so each card reads the same.

// MARK: Identity

/// The tile of an agent: its mark, or its first letter when Apassy does not know the agent.
struct AgentAvatar: View {
    /// The name as the owner knows it (`AgentName.display`).
    let agent: String
    var large = false

    var body: some View { R9AgentMark(name: agent, size: large ? 64 : 40) }
}

/// "Stripe · Payments" in the question of a request: "Allow Codex to use Stripe?", then "Payments"
/// below it. The whole name is always on the screen.
struct DecisionName {
    let short: String
    let rest: String?

    init(_ name: String) {
        let parts = CredentialLooks.titleParts(name)
        short = parts.name
        rest = parts.rest
    }
}

/// What the 40 pt tile of a request shows.
enum DecisionTile {
    /// A credential by its name: the artwork of a known service, else a key. The name says nothing
    /// about the kind of the credential, so the tile does not claim one.
    case credential(String)
    /// A request about something else: a command, a connection.
    case symbol(String)
}

struct DecisionTileView: View {
    let tile: DecisionTile
    @ScaledMetric(relativeTo: .headline) private var tileSize: CGFloat = 40

    var body: some View {
        switch tile {
        case .credential(let name):
            let style = ProviderTileStyle.of(provider: nil, title: name, kind: .custom)
            if case .kind = style.mark {
                symbol("key")
            } else {
                ProviderTile(style: style, size: 40)
            }
        case .symbol(let name):
            symbol(name)
        }
    }

    private func symbol(_ name: String) -> some View {
        let side = min(tileSize, 64)
        return Image(systemName: name)
            .font(.system(size: side * 0.45, weight: .medium))
            .foregroundStyle(R9.mut)
            .frame(width: side, height: side)
            .background(R9.raised, in: .rect(cornerRadius: side / 4, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// The top of a decision: the agent and what it asks for, the question in one sentence, and the
/// environment. Production is a word in the warning color, never the color alone.
struct DecisionHeader: View {
    let agent: String
    let tile: DecisionTile
    let sentence: String
    var detail: String?
    var environment: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            R9RequestMarks(agent: agent) { DecisionTileView(tile: tile) }
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: sentence)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(R9.fg)
                if detail != nil || environment != nil {
                    DecisionSubtitle(detail: detail, environment: environment)
                        .font(.callout)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }
}

/// "Read · Production": the description of a request, with the environment last.
struct DecisionSubtitle: View {
    var detail: String?
    var environment: String?

    /// "Production", and "Production?" while the owner did not confirm it.
    static func isProduction(_ environment: String) -> Bool {
        environment.localizedCaseInsensitiveContains("production")
    }

    var body: some View {
        let first = Text(verbatim: detail ?? "").foregroundStyle(R9.mut)
        if let environment {
            let last = Text(verbatim: environment)
                .foregroundStyle(Self.isProduction(environment) ? R9.warn : R9.mut)
            if detail == nil { last } else { Text("\(first) · \(last)").foregroundStyle(R9.mut) }
        } else {
            first
        }
    }
}

/// The time left. The digits change each second; VoiceOver reads the time of the end, so it does
/// not speak a clock.
struct DecisionClock: View {
    let deadline: Date

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = Decisions.secondsLeft(until: deadline, now: context.date)
            HStack(spacing: 4) {
                Image(systemName: "clock").imageScale(.small)
                Text(verbatim: Decisions.clock(left)).monospacedDigit()
            }
            .font(.subheadline)
            .foregroundStyle(left <= 30 ? R9.warn : R9.mut)
        }
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Expires at \(deadline.formatted(date: .omitted, time: .shortened))")
    }
}

// MARK: Content

/// A thin line between groups.
struct DecisionDivider: View {
    var body: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }
}

/// A message on its own background: a risk, a failure, or a state. The symbol and the words carry
/// the meaning, not only the color.
struct DecisionNotice: View {
    enum Tone {
        case warning
        case failure
        case plain
    }

    let tone: Tone
    let title: String
    var text: String?

    private var ink: Color {
        switch tone {
        case .warning: R9.warn
        case .failure: R9.bad
        case .plain: R9.fg
        }
    }

    private var fill: Color {
        switch tone {
        case .warning: R9.warningBg
        case .failure: R9.dangerBg
        case .plain: R9.raised
        }
    }

    private var symbol: String {
        switch tone {
        case .warning: "exclamationmark.triangle"
        case .failure: "xmark.octagon"
        case .plain: "info.circle"
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(ink)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: title).font(.callout.weight(.semibold)).foregroundStyle(ink)
                if let text, !text.isEmpty {
                    Text(verbatim: text).font(.subheadline).foregroundStyle(R9.fg)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(fill, in: .rect(cornerRadius: 12, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

/// One fact: its name on the left and its value on the right, or one under the other when the text
/// is large. The value is never cut.
struct DecisionFact: View {
    let label: String
    let value: String
    var monospaced = false
    @Environment(\.dynamicTypeSize) private var typeSize

    init(_ label: String, _ value: String, monospaced: Bool = false) {
        self.label = label
        self.value = value
        self.monospaced = monospaced
    }

    var body: some View {
        let large = typeSize.isAccessibilitySize
        let layout = large
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 16))
        VStack(spacing: 0) {
            layout {
                Text(verbatim: label).foregroundStyle(R9.mut)
                Text(verbatim: value)
                    .font(monospaced ? .callout.monospaced() : .body)
                    .foregroundStyle(R9.fg)
                    .multilineTextAlignment(large ? .leading : .trailing)
                    .frame(maxWidth: .infinity, alignment: large ? .leading : .trailing)
                    .textSelection(.enabled)
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
            DecisionDivider()
        }
        .accessibilityElement(children: .combine)
    }
}

/// A named text of the agent or the owner, over the width of the card.
struct DecisionText: View {
    let label: String
    let value: String

    init(_ label: String, _ value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            R9SectionHeader(label)
            Text(verbatim: value)
                .font(.body)
                .foregroundStyle(R9.fg)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The whole command as `CommandDisplay` writes it, and the folder where it runs.
struct DecisionCommand: View {
    let line: String
    var folder: String?
    @ScaledMetric(relativeTo: .subheadline) private var size: CGFloat = 13.5

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            row("terminal", line, "Command", R9.fg)
            if let folder, !folder.isEmpty { row("folder", folder, "Folder", R9.mut) }
        }
    }

    private func row(_ symbol: String, _ text: String, _ name: String, _ ink: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: R9RowIcon.spacing) {
            Image(systemName: symbol)
                .font(.system(size: size))
                .foregroundStyle(R9.mut)
                .frame(minWidth: 18)
                .accessibilityLabel(name)
            Text(verbatim: text)
                .font(.system(size: size, design: .monospaced))
                .foregroundStyle(ink)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

// MARK: The page and its answers

/// A decision as a full screen: the asking Mac and the time left in the bar, the content on one
/// surface, and the answers at a fixed place at the bottom. At the accessibility text sizes, and when
/// the facts (`decisionFacts`) do not fit above them, the answers follow the content: an approval is
/// never in reach while a fact is still below it.
struct DecisionPage<Hero: View, Content: View, Actions: View>: View {
    /// The name of the page for VoiceOver and the back button.
    let title: String
    /// The Mac that asks, as the visible title; nil shows `title`.
    var device: String?
    /// When the answer is too late; nil hides the time.
    var deadline: Date?
    var showsActions = true
    /// The headline, from edge to edge under the bar.
    @ViewBuilder let hero: () -> Hero
    @ViewBuilder let content: () -> Content
    @ViewBuilder let actions: () -> Actions
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var heroHeight: CGFloat = 0
    @State private var factsHeight: CGFloat = 0
    @State private var pageHeight: CGFloat = 0
    /// The first height at a text size: a button that changes while it works must not move the answers.
    @State private var barHeight: CGFloat = 0
    @State private var barTypeSize: DynamicTypeSize?

    private var hasHero: Bool { Hero.self != EmptyView.self }

    private var factsFit: Bool {
        guard factsHeight > 0, pageHeight > 0, barHeight > 0 else { return true }
        return heroHeight + factsHeight + barHeight + 12 <= pageHeight
    }

    private var bar: some View {
        DecisionBar(content: actions)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: {
                guard barTypeSize != typeSize else { return }
                barHeight = $0
                barTypeSize = typeSize
            }
    }

    var body: some View {
        let inline = typeSize.isAccessibilitySize || !factsFit
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                hero().onGeometryChange(for: CGFloat.self) { $0.size.height } action: { heroHeight = $0 }
                VStack(alignment: .leading, spacing: 20) {
                    content()
                    if showsActions, inline { bar }
                }
                .padding(.horizontal, R9.inset)
                .padding(.top, hasHero ? 4 : 20)
                .padding(.bottom, 20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .environment(\.decisionFactsHeight, $factsHeight)
        .modifier(DecisionPageEdge(hasLine: !hasHero))
        .r9SurfaceBackground()
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if showsActions, !inline {
                bar
                    .padding(.horizontal, R9.inset)
                    .padding(.bottom, 8)
                    .r9SurfaceBackground()
            }
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { pageHeight = $0 }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let device {
                ToolbarItem(placement: .principal) {
                    Text(verbatim: device)
                        .font(.headline)
                        .foregroundStyle(R9.fg)
                        .lineLimit(1)
                        .accessibilityLabel("\(title), \(device)")
                        .accessibilityAddTraits(.isHeader)
                }
            }
            if let deadline {
                ToolbarItem(placement: .topBarTrailing) { DecisionClock(deadline: deadline) }
                    .sharedBackgroundVisibility(.hidden)
            }
        }
    }
}

extension EnvironmentValues {
    /// Where a page learns the height of its facts.
    @Entry fileprivate var decisionFactsHeight: Binding<CGFloat>?
}

private struct DecisionFacts: ViewModifier {
    @Environment(\.decisionFactsHeight) private var height

    func body(content: Content) -> some View {
        content.onGeometryChange(for: CGFloat.self) { $0.size.height } action: { height?.wrappedValue = $0 }
    }
}

extension View {
    /// What the owner must be able to read before the answers of the page (`DecisionPage`).
    func decisionFacts() -> some View { modifier(DecisionFacts()) }
}

extension DecisionPage where Hero == EmptyView {
    init(
        title: String, device: String? = nil, deadline: Date? = nil, showsActions: Bool = true,
        @ViewBuilder content: @escaping () -> Content, @ViewBuilder actions: @escaping () -> Actions
    ) {
        self.init(
            title: title, device: device, deadline: deadline, showsActions: showsActions, hero: { EmptyView() },
            content: content, actions: actions)
    }
}

/// The line under the bar of a page without a headline of its own.
private struct DecisionPageEdge: ViewModifier {
    let hasLine: Bool

    func body(content: Content) -> some View {
        if hasLine { content.r9BarLine() } else { content }
    }
}

/// The answers of a decision under a thin line.
struct DecisionBar<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(spacing: 8) {
            DecisionDivider().padding(.bottom, 4)
            content()
        }
    }
}

/// Answers of one size next to each other, or one under the other when the text is large.
struct DecisionButtonRow<Content: View>: View {
    @ViewBuilder let content: () -> Content
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
        layout { content() }
    }
}

/// A lesser action without a surface, as "Deny with comment": red with the `.destructive` role.
struct DecisionTextButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View { Label(configuration: configuration) }

    private struct Label: View {
        let configuration: ButtonStyleConfiguration
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            configuration.label
                .font(.callout)
                .multilineTextAlignment(.center)
                .foregroundStyle(configuration.role == .destructive ? R9.bad : R9.mut)
                .padding(.horizontal, 8)
                .frame(maxWidth: .infinity, minHeight: R9.buttonHeight)
                .contentShape(.rect)
                .opacity(isEnabled ? (configuration.isPressed ? 0.6 : 1) : 0.45)
        }
    }
}

/// How a decision ended, in words, with a symbol and a color.
struct DecisionOutcomeLabel: View {
    let outcome: QuestionOutcome

    private var symbol: String {
        switch outcome.tone {
        case .allowed: "checkmark.circle"
        case .denied: "xmark.circle"
        case .neutral: "clock"
        }
    }

    private var ink: Color {
        switch outcome.tone {
        case .allowed: R9.ok
        case .denied: R9.bad
        case .neutral: R9.fg
        }
    }

    var body: some View {
        Label {
            Text(verbatim: outcome.text)
        } icon: {
            Image(systemName: symbol)
        }
        .font(.callout.weight(.semibold))
        .foregroundStyle(ink)
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// The outcome at the place of the answers, once the owner cannot answer.
struct DecisionOutcomeBar: View {
    let outcome: QuestionOutcome

    private var fill: Color {
        switch outcome.tone {
        case .allowed: R9.successBg
        case .denied: R9.dangerBg
        case .neutral: R9.raised
        }
    }

    var body: some View {
        DecisionOutcomeLabel(outcome: outcome)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: R9.buttonHeight)
            .background(fill, in: .rect(cornerRadius: 12, style: .continuous))
    }
}

// MARK: Words of the answers

/// The owner check of this iPhone, for the words on a button. It only names the check: the answer
/// key asks for it, and it has no passcode fallback.
enum OwnerCheckName {
    static let current: (name: String, symbol: String) = {
        let context = LAContext()
        defer { context.invalidate() }
        // The type is known only after this call, also when nothing is enrolled.
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .touchID ? ("Touch ID", "touchid") : ("Face ID", "faceid")
    }()
}

/// The words of the answers to a question. The answer that goes out is `AnswerBar.Choice.answer`;
/// only the label differs from the model's.
@MainActor
enum DecisionWords {
    /// "Allow once with Face ID" only when the check always comes: with "Ask for Face ID" set to a
    /// time in Settings, an answer to a routine request can use an earlier check.
    static func label(_ choice: AnswerBar.Choice, card: QuestionCard, short: Bool = false) -> String {
        switch choice.answer.kind {
        case .approve, .approveOnce:
            !short && QuestionsModel.asksEveryTime(card)
                ? "Allow once with \(OwnerCheckName.current.name)" : "Allow once"
        case .deny: "Deny"
        case .denyWithComment: "Deny with comment"
        default: choice.label
        }
    }

    /// The items that are production only because nobody said what they are.
    static func unconfirmedNotice(_ card: QuestionCard) -> String? {
        let names = card.question.items.filter(\.unconfirmed).map(\.name)
        guard let first = names.first else { return nil }
        return names.count == 1
            ? "Apassy treats \(first) as production until you say what it is."
            : "Apassy treats these as production until you say what they are: \(names.joined(separator: ", "))."
    }
}
