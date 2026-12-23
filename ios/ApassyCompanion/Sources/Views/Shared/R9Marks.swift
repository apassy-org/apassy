import SwiftUI

/// The initials of a person on a quiet color. The same name has the same color everywhere.
struct R9Avatar: View {
    let name: String
    @ScaledMetric private var size: CGFloat

    init(name: String, size: CGFloat = 32) {
        self.name = name
        _size = ScaledMetric(wrappedValue: size, relativeTo: .body)
    }

    var body: some View {
        let side = min(size, 56)
        let color = Self.colors[Self.index(name)]
        Text(verbatim: Self.initials(name))
            .font(.system(size: side * 0.38, weight: .bold))
            .foregroundStyle(Color(rgb: color.ink))
            .frame(width: side, height: side)
            .background(Color(rgb: color.fill), in: .circle)
            .accessibilityHidden(true)
    }

    static func initials(_ name: String) -> String {
        let words = name.split(whereSeparator: { !$0.isLetter && !$0.isNumber })
        let letters = [words.first, words.count > 1 ? words.last : nil].compactMap { $0?.first }
        return letters.isEmpty ? "?" : String(letters).uppercased()
    }

    private static let colors: [(fill: UInt32, ink: UInt32)] = [
        (0xD7E8FF, 0x18549A), (0xFFDFBF, 0x903C14), (0xB4EDDB, 0x056549), (0xFCE5A4, 0x79501E), (0xF6CFC9, 0x822C24),
    ]

    private static func index(_ name: String) -> Int {
        switch name.uppercased().unicodeScalars.first {
        case "A"?: 0
        case "O"?: 1
        case "J"?: 2
        case "M"?: 3
        case "E"?: 4
        case let scalar?: Int(scalar.value) % colors.count
        case nil: 0
        }
    }
}

/// The first people of a list, one over the other.
struct R9AvatarStack: View {
    let names: [String]
    @Environment(\.r9Surface) private var surface

    var body: some View {
        HStack(spacing: -6) {
            ForEach(Array(names.prefix(3).enumerated()), id: \.offset) { _, name in
                R9Avatar(name: name, size: 26)
                    .padding(2)
                    .background(surface, in: .circle)
            }
        }
        .accessibilityHidden(true)
    }
}

/// The tile of an agent: its own mark when Apassy knows the agent, else its first letter.
struct R9AgentMark: View {
    let name: String
    @ScaledMetric private var size: CGFloat

    init(name: String, size: CGFloat = 40) {
        self.name = name
        _size = ScaledMetric(wrappedValue: size, relativeTo: .body)
    }

    private enum Brand: String, CaseIterable {
        case codex, claude, cursor, t3
    }

    private var brand: Brand? {
        let words = name.lowercased().split(whereSeparator: { !$0.isLetter && !$0.isNumber })
        return Brand.allCases.first { brand in words.contains { $0 == brand.rawValue } }
    }

    var body: some View {
        let side = min(size, 64)
        let shape = RoundedRectangle(cornerRadius: side / 4, style: .continuous)
        mark(side)
            .foregroundStyle(ink)
            .frame(width: side, height: side)
            .background(fill, in: shape)
            .overlay { shape.strokeBorder(Color(rgb: 0x808080).opacity(0.24), lineWidth: 1) }
            .accessibilityHidden(true)
    }

    @ViewBuilder
    private func mark(_ side: CGFloat) -> some View {
        switch brand {
        case .codex: image("mark-codex", side * 0.7)
        case .claude: image("mark-claude", side * 0.6)
        case .cursor: image("mark-cursor", side * 0.6)
        case .t3: Text(verbatim: "T3").font(.system(size: side * 0.42, weight: .bold))
        case nil:
            Text(verbatim: ProviderTileStyle.letter(name)).font(.system(size: side * 0.45, weight: .semibold))
        }
    }

    private func image(_ name: String, _ side: CGFloat) -> some View {
        Image(name).resizable().scaledToFit().frame(width: side, height: side)
    }

    private var ink: Color {
        switch brand {
        case .codex, .cursor: .white
        case .claude: Color(rgb: 0xFFF4E8)
        case .t3: Color(rgb: 0xEAF1FF)
        case nil: R9.fg
        }
    }

    private var fill: AnyShapeStyle {
        switch brand {
        case .codex: AnyShapeStyle(Self.gradient([0x78CEFF, 0x186CEE, 0x154FC4]))
        case .claude: AnyShapeStyle(Color(rgb: 0xD97852))
        case .cursor: AnyShapeStyle(Color(rgb: 0x181818))
        case .t3: AnyShapeStyle(Self.gradient([0x28303E, 0x151A22]))
        case nil: AnyShapeStyle(R9.raised)
        }
    }

    private static func gradient(_ colors: [UInt32]) -> LinearGradient {
        LinearGradient(colors: colors.map { Color(rgb: $0) }, startPoint: .topLeading, endPoint: .bottomTrailing)
    }
}

/// An agent and what it asks for, with three dots between them.
struct R9RequestMarks<Target: View>: View {
    let agent: String
    @ViewBuilder let target: Target

    var body: some View {
        HStack(spacing: 18) {
            R9AgentMark(name: agent)
            HStack(spacing: 5) {
                ForEach(0..<3, id: \.self) { _ in
                    Circle().fill(R9.mut).frame(width: 4, height: 4)
                }
            }
            .opacity(0.65)
            target
        }
        .accessibilityHidden(true)
    }
}

/// The folder of the design: a blue folder with a lighter front.
struct R9FolderArt: View {
    @ScaledMetric private var width: CGFloat

    init(width: CGFloat = 39) {
        _width = ScaledMetric(wrappedValue: width, relativeTo: .body)
    }

    var body: some View {
        let height = width * 0.78
        ZStack(alignment: .bottom) {
            FolderBack().fill(Color(rgb: 0x3086EB))
            RoundedRectangle(cornerRadius: width * 0.09, style: .continuous)
                .fill(Color(rgb: 0x5EA3F0))
                .frame(height: height * 0.74)
        }
        .frame(width: width, height: height)
        .accessibilityHidden(true)
    }

    private struct FolderBack: Shape {
        func path(in rect: CGRect) -> Path {
            let radius = rect.width * 0.09
            var path = Path()
            path.addRoundedRect(
                in: CGRect(x: rect.minX, y: rect.minY, width: rect.width * 0.48, height: rect.height * 0.6),
                cornerSize: CGSize(width: radius, height: radius), style: .continuous)
            path.addRoundedRect(
                in: CGRect(x: rect.minX, y: rect.minY + rect.height * 0.13, width: rect.width, height: rect.height * 0.8),
                cornerSize: CGSize(width: radius, height: radius), style: .continuous)
            return path
        }
    }
}

/// The small color of a vault, next to its name.
struct R9VaultDot: View {
    /// The place of the vault among the vaults of this iPhone.
    let index: Int

    var body: some View {
        RoundedRectangle(cornerRadius: 2.5, style: .continuous)
            .fill(Self.colors[max(0, index) % Self.colors.count])
            .frame(width: 7, height: 7)
            .accessibilityHidden(true)
    }

    private static let colors = [
        R9.dynamic(0x256BD3, 0x59A4FF), R9.dynamic(0x12865C, 0x45C59C), R9.dynamic(0xBF7113, 0xECAA55),
    ]
}
