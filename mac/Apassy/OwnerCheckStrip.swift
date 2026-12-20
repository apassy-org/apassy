import AppKit
import ApassyMacKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

struct OwnerCheckStrip: View {
    let check: OwnerCheck
    let model: any OwnerCheckHandling
    let title: String

    var body: some View {
        HStack(spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(check.error == .touchIDFailed ? "Touch ID didn’t match" : title)
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)
                HStack(spacing: DS.s1) {
                    if let message = check.error?.message {
                        Text(message).foregroundStyle(Color.productionText)
                    }
                    if check.allowPassphrase {
                        Button("Use Passphrase") { Task { await model.usePassphrase(checkID: check.checkID) } }
                            .buttonStyle(.link)
                    }
                }
                .font(.callout)
            }
            Spacer(minLength: DS.s2)
            Button("Cancel") { Task { await model.cancel(checkID: check.checkID) } }.fixedSize()
        }
    }
}

/// The text beside the glyph while an automatic Touch ID check waits in the answer tray. A touch
/// answers, so the tray shows this in place of the Allow button.
struct TouchToAllow: View {
    let check: OwnerCheck
    let model: any OwnerCheckHandling
    let title: String

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(title)
                .font(.system(size: 13, weight: .semibold))
                .lineLimit(1)
            if check.allowPassphrase {
                Button("Use Passphrase") { Task { await model.usePassphrase(checkID: check.checkID) } }
                    .buttonStyle(.link)
                    .font(.callout)
            }
        }
        .fixedSize()
    }
}

extension OwnerCheck.Failure {
    var message: String {
        switch self {
        case .touchIDFailed: "Try again."
        case .wrongPassphrase: "The passphrase is incorrect."
        case .unknown: "The owner check failed. Try again."
        }
    }
}

struct TouchIDGlyph: View {
    let check: OwnerCheck
    let model: any OwnerCheckHandling
    let label: String
    let simulated: Bool

    var body: some View {
        Group {
            if simulated {
                Button {
                    Task { await model.finishTouch(check.checkID, outcome: .passed) }
                } label: {
                    Image(systemName: "touchid").font(.system(size: 24))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(label)
            } else {
                EmbeddedTouchID(check: check, model: model, label: label)
                    .id(check.checkID)
            }
        }
        .frame(width: DS.lead, height: DS.lead)
    }
}

private struct EmbeddedTouchID: NSViewRepresentable {
    let check: OwnerCheck
    let model: any OwnerCheckHandling
    let label: String

    final class Container: NSView {
        var attached: (() -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard window != nil else { return }
            // Wait until AppKit installs the authentication view in the panel.
            Task { @MainActor [weak self] in
                guard let self, window?.isVisible == true else { return }
                attached?()
            }
        }
    }

    @MainActor
    final class Coordinator {
        let context: LAContext
        let lease: TouchCheckLease

        init(_ id: String) {
            let context = LAContext()
            self.context = context
            lease = TouchCheckLease(checkID: id, context: context)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(check.checkID) }

    func makeNSView(context: Context) -> Container {
        let container = Container()
        let auth = LAAuthenticationView(context: context.coordinator.context, controlSize: .regular)
        auth.setAccessibilityLabel(label)
        auth.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(auth)
        NSLayoutConstraint.activate([
            auth.centerXAnchor.constraint(equalTo: container.centerXAnchor),
            auth.centerYAnchor.constraint(equalTo: container.centerYAnchor)
        ])

        let lease = context.coordinator.lease
        let reason = check.reason
        container.attached = { [weak model, weak lease] in
            guard let model, let lease, model.attachTouch(lease, checkID: lease.checkID) else { return }
            lease.start(reason: reason) { [weak model] id, outcome in
                Task { await model?.finishTouch(id, outcome: outcome) }
            }
        }
        return container
    }

    func updateNSView(_ nsView: Container, context: Context) {
        nsView.subviews.first?.setAccessibilityLabel(label)
    }

    static func dismantleNSView(_ nsView: Container, coordinator: Coordinator) {
        nsView.attached = nil
        coordinator.lease.invalidate()
    }
}

struct PassphraseRow: View {
    let action: String
    let error: String?
    let isWorking: Bool
    let submit: (VaultPassphrase) -> Void
    let cancel: () -> Void
    var firstInput: (() -> Void)? = nil
    @State private var enteredText = false
    // As in the unlock view, SwiftUI binds the field to a @State String.
    // Clear it on send and on disappear. VaultPassphrase converts it to UTF-8 bytes before the core call.
    @State private var passphrase = ""
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "lock", size: DS.lead)
            HStack(alignment: .lastTextBaseline, spacing: DS.s2) {
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text("Passphrase").font(.system(size: 11, weight: .semibold))
                    SecureField("Passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .labelsHidden()
                        .focused($focused)
                        .onSubmit(send)
                        .onChange(of: passphrase.isEmpty) { _, isEmpty in
                            guard !isEmpty, !enteredText else { return }
                            enteredText = true
                            firstInput?()
                        }
                        .disabled(isWorking)
                    if let error {
                        Text(error).font(.system(size: 11)).foregroundStyle(Color.productionText).lineLimit(2)
                    }
                }
                .layoutPriority(1)
                Button("Cancel", action: cancel).fixedSize().disabled(isWorking)
                Button(action, action: send)
                    .buttonStyle(.borderedProminent)
                    .disabled(passphrase.isEmpty || isWorking)
                    .fixedSize()
            }
        }
        .onAppear { focused = true }
        .onDisappear { passphrase = "" }
    }

    private func send() {
        guard !passphrase.isEmpty, !isWorking else { return }
        let secret = VaultPassphrase(passphrase)
        passphrase = ""
        submit(secret)
    }
}

extension PassphraseRow {
    init(action: String, check: OwnerCheck, model: any OwnerCheckHandling, firstInput: (() -> Void)? = nil) {
        self.init(
            action: action, error: check.error?.message ?? model.message, isWorking: model.isSending,
            submit: { passphrase in
                Task { await model.submitOwnerCheck(passphrase: passphrase, checkID: check.checkID) }
            },
            cancel: { Task { await model.cancel(checkID: check.checkID) } },
            firstInput: firstInput
        )
    }
}
