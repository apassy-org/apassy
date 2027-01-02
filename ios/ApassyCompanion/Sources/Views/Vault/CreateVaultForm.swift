import SwiftUI

/// "Create a vault": the name, and the passphrase twice. The buttons scroll with the form, and the field
/// in use, its error included, stands above the keyboard.
struct CreateVaultForm: View {
    private typealias Field = ICloudVaultModel.Field

    private struct Problem: Equatable {
        let field: Field
        let text: String
    }

    private enum Place: Hashable {
        case field(Field)
        case passphrases
        case message
    }

    private struct ScrollTarget: Equatable {
        let focused: Field?
        let problem: Problem?
        let message: String?
    }

    @Bindable var model: ICloudVaultModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var name = ICloudVaultModel.defaultName
    @State private var passphrase = ""
    @State private var repeated = ""
    @State private var problem: Problem?
    @FocusState private var nameFocused: Bool
    @FocusState private var passphraseFocused: Bool
    @FocusState private var repeatedFocused: Bool

    private var focused: Field? {
        nameFocused ? .name : passphraseFocused ? .passphrase : repeatedFocused ? .repeated : nil
    }

    var body: some View {
        ScrollViewReader { proxy in
            form
                .task(id: ScrollTarget(focused: focused, problem: problem, message: model.message)) {
                    guard let place else { return }
                    // The keyboard first: it changes the part of the screen that is free.
                    try? await Task.sleep(for: .milliseconds(350))
                    guard !Task.isCancelled else { return }
                    withAnimation(reduceMotion ? nil : .snappy) { proxy.scrollTo(place, anchor: .center) }
                }
        }
        .r9SurfaceBackground()
        .onChange(of: name) { clearProblem(.name) }
        .onChange(of: passphrase) { _, typed in if !typed.isEmpty { clearProblem(.passphrase) } }
        .onChange(of: repeated) { _, typed in if !typed.isEmpty { clearProblem(.repeated) } }
        .onChange(of: scenePhase) { _, phase in if phase == .background { clear() } }
        .onDisappear(perform: clear)
    }

    /// What has to be on the screen now. The two passphrases fit together, except in very large text.
    private var place: Place? {
        guard let field = problem?.field ?? focused else { return model.message == nil ? nil : .message }
        return field == .name || typeSize.isAccessibilitySize ? .field(field) : .passphrases
    }

    private var form: some View {
        PairingScreen(scrollsActions: true) {
            VStack(spacing: 24) {
                PairingHero(
                    symbol: "lock.iphone", title: "Create a vault",
                    message: "The passphrase is the only key to this vault. Nobody can reset it.")
                if let message = model.message {
                    CalloutView(symbol: "exclamationmark.triangle.fill", tint: R9.warn, text: message)
                        .id(Place.message)
                }
                VaultUtilityCard {
                    VStack(spacing: 16) {
                        VaultPassphraseField(
                            title: "Name", text: $name, isSecret: false, isDisabled: model.isWorking,
                            problem: text(of: .name), focus: $nameFocused, onSubmit: { passphraseFocused = true }
                        )
                        .submitLabel(.next)
                        .id(Place.field(.name))
                        VStack(spacing: 16) {
                            VaultPassphraseField(
                                title: "Passphrase, at least 12 characters", text: $passphrase,
                                isDisabled: model.isWorking,
                                note:
                                    "Use one that you can remember or write down. A strong password from iOS is saved in Passwords, not in Apassy.",
                                problem: text(of: .passphrase), focus: $passphraseFocused,
                                onSubmit: { repeatedFocused = true }
                            )
                            .submitLabel(.next)
                            .id(Place.field(.passphrase))
                            VaultPassphraseField(
                                title: "Passphrase again", text: $repeated, isDisabled: model.isWorking,
                                problem: text(of: .repeated), focus: $repeatedFocused, onSubmit: create
                            )
                            .submitLabel(.go)
                            .id(Place.field(.repeated))
                        }
                        .id(Place.passphrases)
                    }
                    .padding(.vertical, R9.inset)
                }
            }
        } actions: {
            Button(action: create) {
                if model.isWorking {
                    ProgressView().tint(.white).accessibilityLabel("Creating the vault")
                } else {
                    Text("Create the vault")
                }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(model.isWorking || passphrase.isEmpty || repeated.isEmpty)
            .accessibilityIdentifier("create.vault")
            LockNotice()
            Button("Cancel") {
                clear()
                Task { await model.cancel() }
            }
            .buttonStyle(R9SecondaryButtonStyle())
        }
    }

    private func text(of field: Field) -> String? { problem?.field == field ? problem?.text : nil }

    private func clearProblem(_ field: Field) {
        // A new passphrase can also end a difference.
        if problem?.field == field || (field == .passphrase && problem?.field == .repeated) { problem = nil }
    }

    private func create() {
        guard !model.isWorking else { return }
        // A typing mistake keeps the fields; a real try takes them.
        if let field = ICloudVaultModel.problemField(name: name, passphrase: passphrase, repeated: repeated),
            let text = ICloudVaultModel.problem(name: name, passphrase: passphrase, repeated: repeated)
        {
            problem = Problem(field: field, text: text)
            AccessibilityNotification.Announcement(text).post()
            return
        }
        problem = nil
        let (typed, again) = (passphrase, repeated)
        clear()
        Task { await model.create(name: name, passphrase: typed, repeated: again) }
    }

    private func clear() {
        passphrase = ""
        repeated = ""
    }
}

/// A labeled text field on a card of the vault setup.
struct VaultPassphraseField: View {
    let title: String
    @Binding var text: String
    var isSecret = true
    var isDisabled = false
    /// Quiet help under the field. `problem` takes its place.
    var note: String?
    var problem: String?
    /// The focus of the form, when it moves between its fields.
    var focus: FocusState<Bool>.Binding?
    var onSubmit: () -> Void = {}
    @FocusState private var ownFocus: Bool

    private var focused: FocusState<Bool>.Binding { focus ?? $ownFocus }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
            field
                .textFieldStyle(.plain)
                .foregroundStyle(R9.fg)
                .autocorrectionDisabled()
                .focused(focused)
                .disabled(isDisabled)
                .onSubmit(onSubmit)
                .accessibilityLabel(title)
                .accessibilityHint(problem ?? note ?? "")
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(minHeight: R9.buttonHeight)
                .background(R9.raised, in: .rect(cornerRadius: 9, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(borderColor, lineWidth: focused.wrappedValue || problem != nil ? 2 : 1)
                        .allowsHitTesting(false)
                }
                // The margin of the field is part of its touch target.
                .contentShape(.rect)
                .onTapGesture { focused.wrappedValue = true }
            if let problem {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.circle.fill").accessibilityHidden(true)
                    Text(problem)
                }
                .font(.footnote)
                .foregroundStyle(R9.bad)
                .fixedSize(horizontal: false, vertical: true)
            } else if let note {
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var borderColor: Color {
        problem != nil ? R9.bad : focused.wrappedValue ? R9.link : R9.edge
    }

    @ViewBuilder private var field: some View {
        if isSecret {
            SecureField(title, text: $text, prompt: Text(verbatim: ""))
                .textInputAutocapitalization(.never)
        } else {
            TextField(title, text: $text, prompt: Text(verbatim: ""))
                .textInputAutocapitalization(.words)
        }
    }
}
