import ApassyMacKit
import SwiftUI

/// The tile of an agent, a credential or a destination on a request card. It is decorative: the
/// name is always beside it.
struct RequestMark: View {
    enum Subject: Equatable {
        case agent(String)
        case credential(String)
        case destination
    }

    let subject: Subject

    static let side: CGFloat = 36

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        mark
            .foregroundStyle(ink)
            .frame(width: Self.side, height: Self.side)
            .background(fill, in: shape)
            .overlay { shape.strokeBorder(dynamic(0x808080, 0x808080).opacity(0.24), lineWidth: 1) }
            .accessibilityHidden(true)
    }

    private var brand: AgentBrand? {
        guard case .agent(let name) = subject else { return nil }
        return AgentBrand(name: name)
    }

    private var service: ServiceMark? {
        guard case .credential(let name) = subject else { return nil }
        return ServiceMark.of(name)
    }

    @ViewBuilder private var mark: some View {
        switch subject {
        case .agent(let name):
            if let brand {
                if let asset = brand.asset {
                    Icon(name: asset, size: brand == .codex ? 25 : 22)
                } else {
                    Text(verbatim: "T3").font(.system(size: 15, weight: .bold))
                }
            } else {
                Text(verbatim: name.first { $0.isLetter || $0.isNumber }.map { String($0).uppercased() } ?? "?")
                    .font(.system(size: 16, weight: .semibold))
            }
        case .credential:
            Icon(name: service?.asset ?? "key-round", size: service == nil ? 20 : 22)
        case .destination:
            Icon(name: "globe", size: 20)
        }
    }

    private var ink: Color {
        switch brand {
        case .codex, .cursor: .white
        case .claude: dynamic(0xfff4e8, 0xfff4e8)
        case .t3: dynamic(0xeaf1ff, 0xeaf1ff)
        case nil: service.map { dynamic($0.ink, $0.ink) } ?? R9.fg
        }
    }

    private var fill: AnyShapeStyle {
        switch brand {
        case .codex: Self.gradient(0x78ceff, 0x186cee, 0x154fc4)
        case .claude: AnyShapeStyle(dynamic(0xd97852, 0xd97852))
        case .cursor: AnyShapeStyle(dynamic(0x181818, 0x181818))
        case .t3: Self.gradient(0x28303e, 0x151a22)
        case nil: AnyShapeStyle(service.map { dynamic($0.fill, $0.fill) } ?? R9.raised)
        }
    }

    private static func gradient(_ colors: UInt32...) -> AnyShapeStyle {
        AnyShapeStyle(LinearGradient(
            colors: colors.map { dynamic($0, $0) }, startPoint: .topLeading, endPoint: .bottomTrailing
        ))
    }
}
