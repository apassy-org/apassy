import SwiftUI

public struct Icon: View {
    private let name: String
    private let size: CGFloat

    public init(name: String, size: CGFloat = DS.icon) {
        self.name = name
        self.size = size
    }

    public var body: some View {
        Image(name, bundle: .module)
            .renderingMode(.template)
            .resizable()
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

/// The Apassy mark for the menu bar. `MenuBarExtra` draws the image of its label at the size of the
/// image and ignores `resizable()` and `frame()`, so the image itself has the size of an icon.
public struct MenuBarMark: View {
    static let image = iconSized(
        Bundle.module.image(forResource: "apassy-mark")
            ?? NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil)
            ?? NSImage()
    )

    /// A template copy of `image` with the height of an icon and the same proportions.
    static func iconSized(_ image: NSImage) -> NSImage {
        guard image.size.height > 0, let sized = image.copy() as? NSImage else { return image }
        sized.size = NSSize(width: DS.icon * image.size.width / image.size.height, height: DS.icon)
        sized.isTemplate = true
        return sized
    }

    public init() {}

    public var body: some View {
        Image(nsImage: Self.image).accessibilityHidden(true)
    }
}

public struct Tile: View {
    private let icon: String
    private let size: CGFloat
    private let tint: Color?

    public init(icon: String, size: CGFloat = 28, tint: Color? = nil) {
        self.icon = icon
        self.size = size
        self.tint = tint
    }

    public var body: some View {
        let iconSize = size >= DS.lead ? DS.iconLead : (size >= 28 ? DS.icon : DS.signifier)
        RoundedRectangle(cornerRadius: size >= 28 ? DS.rLg : DS.rMd, style: .continuous)
            .fill(.quaternary)
            .frame(width: size, height: size)
            .overlay {
                Icon(name: icon, size: iconSize)
                    .foregroundStyle(tint.map { AnyShapeStyle($0) } ?? AnyShapeStyle(.primary))
            }
    }
}

public enum Tone: Sendable {
    case neutral, production, success, warning

    fileprivate var mark: Color {
        switch self {
        case .neutral: .secondary
        case .production: .red
        case .success: .green
        case .warning: .orange
        }
    }

    fileprivate var ink: AnyShapeStyle {
        switch self {
        case .neutral: AnyShapeStyle(.primary)
        case .production: AnyShapeStyle(Color.productionText)
        case .success: AnyShapeStyle(Color.successText)
        case .warning: AnyShapeStyle(Color.warningText)
        }
    }
}

public struct Tag: View {
    private let text: String
    private let tone: Tone
    private let onAccent: Bool

    public init(text: String, tone: Tone = .neutral, onAccent: Bool = false) {
        self.text = text
        self.tone = tone
        self.onAccent = onAccent
    }

    public var body: some View {
        HStack(spacing: DS.s1) {
            if tone != .neutral {
                Circle().fill(tone.mark).frame(width: DS.s1_5, height: DS.s1_5)
            }
            Text(text).font(.system(size: 11, weight: .medium))
        }
        .foregroundStyle(onAccent ? AnyShapeStyle(dynamic(0xc10007, 0xc10007)) : tone.ink)
        .padding(.horizontal, DS.s2)
        .frame(height: DS.s5)
        .background(RoundedRectangle(cornerRadius: DS.rSm, style: .continuous).fill(background))
        .fixedSize()
    }

    private var background: AnyShapeStyle {
        if onAccent { return AnyShapeStyle(Color.white) }
        return tone == .neutral ? AnyShapeStyle(.quaternary) : AnyShapeStyle(tone.mark.opacity(0.12))
    }
}

public struct Person: View {
    private let initials: String

    public init(initials: String) {
        self.initials = initials
    }

    public var body: some View {
        Circle().fill(.quaternary).frame(width: DS.s6, height: DS.s6)
            .overlay(Text(initials).font(.system(size: 10, weight: .semibold)))
    }
}

public struct IconButton: View {
    private let icon: String
    private let label: String
    private let action: () -> Void

    public init(icon: String, label: String, action: @escaping () -> Void) {
        self.icon = icon
        self.label = label
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            Icon(name: icon).frame(width: DS.iconButton, height: DS.iconButton)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .foregroundStyle(.secondary)
        .help(label)
        .accessibilityLabel(label)
    }
}

public struct PrimaryButton: View {
    private let title: String
    private let enabled: Bool
    private let action: () -> Void

    public init(title: String, enabled: Bool = true, action: @escaping () -> Void) {
        self.title = title
        self.enabled = enabled
        self.action = action
    }

    public var body: some View {
        if enabled {
            Button(title, action: action)
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
        } else {
            Button(title, action: action)
                .buttonStyle(.bordered)
                .disabled(true)
        }
    }
}

#if DEBUG
#Preview("Atoms · Light") {
    atomsPreview().preferredColorScheme(.light)
}

#Preview("Atoms · Dark") {
    atomsPreview().preferredColorScheme(.dark)
}

@MainActor private func atomsPreview() -> some View {
    HStack(spacing: DS.s3) {
        Icon(name: "terminal")
        Tile(icon: "key-round", size: DS.lead)
        Tag(text: "Production", tone: .production)
        Person(initials: "AK")
        IconButton(icon: "x", label: "Close") {}
        PrimaryButton(title: "Create Vault") {}
    }
    .padding(DS.s4)
}
#endif
