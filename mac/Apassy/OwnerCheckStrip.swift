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
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(R9.fg)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: DS.s1) {
                    if let message = check.error?.message {
                        Text(message).foregroundStyle(R9.bad)
                    }
                    if check.allowPassphrase {
                        Button("Use Passphrase") { Task { await model.usePassphrase(checkID: check.checkID) } }
                            .buttonStyle(.link)
                            .foregroundStyle(R9.link)
                    }
                }
                .font(.system(size: 13))
            }
            Spacer(minLength: DS.s2)
            Button("Cancel") { Task { await model.cancel(checkID: check.checkID) } }
                .buttonStyle(R9SecondaryButtonStyle())
                .fixedSize()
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
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(R9.fg)
                .lineLimit(1)
            if check.allowPassphrase {
                Button("Use Passphrase") { Task { await model.usePassphrase(checkID: check.checkID) } }
                    .buttonStyle(.link)
                    .foregroundStyle(R9.link)
                    .font(.system(size: 13))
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
                    Image(systemName: "touchid").font(.system(size: 30)).foregroundStyle(R9.link)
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
    /// Puts the buttons below the field. The request panel is too narrow for one row.
    var stacked = false
    @State private var enteredText = false
    // As in the unlock view, SwiftUI binds the field to a @State String.
    // Clear it on send and on disappear. VaultPassphrase converts it to UTF-8 bytes before the core call.
    @State private var passphrase = ""
    @FocusState private var focused: Bool

    var body: some View {
        Group {
            if stacked {
                VStack(alignment: .leading, spacing: DS.s3) {
                    entry
                    HStack(spacing: DS.s2) {
                        cancelButton
                        Spacer(minLength: DS.s2)
                        sendButton
                    }
                }
            } else {
                HStack(spacing: DS.s3) {
                    Tile(icon: "lock", size: DS.lead)
                    HStack(alignment: .lastTextBaseline, spacing: DS.s2) {
                        entry.layoutPriority(1)
                        cancelButton
                        sendButton
                    }
                }
            }
        }
        .onAppear { focused = true }
        .onDisappear { passphrase = "" }
    }

    private var entry: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            Text("Passphrase").font(.system(size: 12, weight: .medium)).foregroundStyle(R9.mut)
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
                Text(error)
                    .font(.system(size: 12))
                    .foregroundStyle(R9.bad)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var cancelButton: some View {
        Button("Cancel", action: cancel)
            .buttonStyle(R9SecondaryButtonStyle())
            .disabled(isWorking)
            .fixedSize()
    }

    private var sendButton: some View {
        Button(action, action: send)
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(passphrase.isEmpty || isWorking)
            .fixedSize()
    }

    private func send() {
        guard !passphrase.isEmpty, !isWorking else { return }
        let secret = VaultPassphrase(passphrase)
        passphrase = ""
        submit(secret)
    }
}

extension PassphraseRow {
    init(
        action: String, check: OwnerCheck, model: any OwnerCheckHandling, stacked: Bool = false,
        firstInput: (() -> Void)? = nil
    ) {
        self.init(
            action: action, error: check.error?.message ?? model.message, isWorking: model.isSending,
            submit: { passphrase in
                Task { await model.submitOwnerCheck(passphrase: passphrase, checkID: check.checkID) }
            },
            cancel: { Task { await model.cancel(checkID: check.checkID) } },
            firstInput: firstInput, stacked: stacked
        )
    }
}
