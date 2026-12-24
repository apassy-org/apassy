import ApassyVaultKit
import SwiftUI

/// The password generator. From the "+" menu it copies; from a password field it also offers
/// "Use this password". A generated value is not in the vault, so it needs no owner check.
struct GeneratorView: View {
    @State private var model: GeneratorModel
    let onUse: ((String) -> Void)?
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var typeSize

    init(model: GeneratorModel, onUse: ((String) -> Void)?) {
        _model = State(initialValue: model)
        self.onUse = onUse
    }

    var body: some View {
        NavigationStack {
            VaultUtilityPage {
                VaultUtilityCard {
                    VStack(alignment: .leading, spacing: 14) {
                        Text(SecretText.attributed(model.value))
                            .font(.title3.monospaced())
                            .foregroundStyle(R9.fg)
                            .frame(maxWidth: .infinity, minHeight: 64, alignment: .leading)
                            .textSelection(.disabled)
                            .contentTransition(.opacity)
                            .accessibilityLabel(model.value)
                        StrengthBar(strength: model.strength, bits: model.bits)
                    }
                    .padding(.vertical, 16)
                    valueActions
                        .padding(.vertical, 12)
                }
                if let error = model.error {
                    CalloutView(symbol: "exclamationmark.triangle.fill", tint: R9.bad, text: error)
                }
                VaultUtilityCard(title: "Options") {
                    Picker("Style", selection: Binding(get: { model.options.style }, set: { model.setStyle($0) })) {
                        ForEach(GeneratorOptions.Style.allCases) { style in
                            Text(style.label).tag(style)
                        }
                    }
                    .pickerStyle(.segmented)
                    .padding(.vertical, 12)
                    options
                }
                .tint(R9.blue)
            }
            .navigationTitle("Password generator")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) { dismiss() }
                }
            }
            // The decision stays in one place below the options.
            .safeAreaInset(edge: .bottom) {
                if let onUse {
                    Button("Use this password") {
                        onUse(model.value)
                        dismiss()
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(model.value.isEmpty)
                    .padding(.horizontal, R9.inset)
                    .padding(.vertical, 12)
                    .r9SurfaceBackground()
                }
            }
            .task(id: model.options) { await model.regenerate() }
            .sensoryFeedback(.selection, trigger: model.generation)
            .onDisappear { model.clear() }
        }
    }

    private var valueActions: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        return layout {
            Button("Regenerate", systemImage: "arrow.clockwise") {
                Task { await model.regenerate() }
            }
            .buttonStyle(R9SecondaryButtonStyle())
            // One main action: Copy, or "Use this password" when a field waits for the value.
            if onUse == nil {
                copyButton.buttonStyle(R9PrimaryButtonStyle())
            } else {
                copyButton.buttonStyle(R9SecondaryButtonStyle())
            }
        }
        .lineLimit(1)
        .minimumScaleFactor(0.7)
    }

    private var copyButton: some View {
        Button("Copy", systemImage: "square.on.square") { vault.copyGenerated(model.value) }
            .disabled(model.value.isEmpty)
    }

    @ViewBuilder
    private var options: some View {
        switch model.options.style {
        case .random:
            lengthSlider
            Toggle("Digits", isOn: $model.options.digits)
            Toggle("Symbols", isOn: $model.options.symbols)
        case .memorable:
            Stepper("Words: \(model.options.words)", value: $model.options.words, in: 3...10)
            VaultUtilityField("Separator") {
                Picker("Separator", selection: $model.options.separator) {
                    ForEach(GeneratorOptions.separators, id: \.self) { separator in
                        Text(Self.separatorName(separator)).tag(separator)
                    }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .tint(R9.link)
            }
            Toggle("Capitalize", isOn: $model.options.capitalize)
        case .pin:
            lengthSlider
        }
    }

    private var lengthSlider: some View {
        let range = GeneratorOptions.lengths(model.options.style)
        return VStack(alignment: .leading) {
            VaultUtilityField("Length") {
                Text("\(model.options.length)").monospacedDigit()
            }
            // The slider reads the name and the value.
            .accessibilityHidden(true)
            Slider(
                value: $model.length, in: Double(range.lowerBound)...Double(range.upperBound), step: 1
            ) {
                Text("Length")
            } minimumValueLabel: {
                Text("\(range.lowerBound)").font(.caption)
            } maximumValueLabel: {
                Text("\(range.upperBound)").font(.caption)
            }
            .accessibilityValue("\(model.options.length)")
        }
        .padding(.vertical, 12)
    }

    static func separatorName(_ separator: String) -> String {
        switch separator {
        case "-": "Hyphen (-)"
        case ".": "Period (.)"
        case "_": "Underscore (_)"
        case " ": "Space"
        case ",": "Comma (,)"
        default: separator
        }
    }
}

/// The strength of a value as five segments and words: "Very strong, 118 bits".
struct StrengthBar: View {
    let strength: Strength?
    let bits: Double

    var body: some View {
        let score = strength?.score ?? -1
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                ForEach(0..<5) { index in
                    Capsule()
                        .fill(index <= score ? color(score) : R9.edge)
                        .frame(height: 6)
                }
            }
            if let strength {
                Text("\(strength.label), \(Int(bits.rounded())) bits")
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(strength.map { "Strength: \($0.label), \(Int(bits.rounded())) bits" } ?? "Strength unknown")
    }

    private func color(_ score: Int) -> Color {
        switch score {
        case ..<1: R9.bad
        case 1, 2: R9.warn
        default: R9.ok
        }
    }
}

/// The page of a vault utility: cards with one margin, on the background of the design.
struct VaultUtilityPage<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 24) { content }
                .padding(.horizontal, 16)
                .padding(.vertical, 20)
        }
        .r9SurfaceBackground()
    }
}

/// A card of a vault utility, with an optional name above and an explanation below. Each view of
/// the content is a row; a line separates the rows. A row with long text adds its own vertical space.
struct VaultUtilityCard<Content: View>: View {
    var title: String?
    var footer: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let title {
                R9SectionHeader(title).padding(.horizontal, R9.inset)
            }
            R9Card {
                Group(subviews: content) { rows in
                    ForEach(rows) { row in
                        if row.id != rows.first?.id {
                            Rectangle().fill(R9.stroke).frame(height: 1)
                                .padding(.horizontal, R9.inset)
                                .accessibilityHidden(true)
                        }
                        row
                            .padding(.horizontal, R9.inset)
                            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
                    }
                }
            }
            .foregroundStyle(R9.fg)
            if let footer {
                Text(footer)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, R9.inset)
            }
        }
    }
}

/// A name at the left edge and its value or control at the right edge; below each other in very
/// large text.
struct VaultUtilityField<Value: View>: View {
    private let title: String
    private let value: Value
    @Environment(\.dynamicTypeSize) private var typeSize

    init(_ title: String, @ViewBuilder value: () -> Value) {
        self.title = title
        self.value = value()
    }

    var body: some View {
        let large = typeSize.isAccessibilitySize
        let layout = large
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(spacing: 12))
        layout {
            Text(title).foregroundStyle(R9.fg)
            if !large { Spacer(minLength: 0) }
            value
                .foregroundStyle(R9.mut)
                .multilineTextAlignment(large ? .leading : .trailing)
        }
    }
}
