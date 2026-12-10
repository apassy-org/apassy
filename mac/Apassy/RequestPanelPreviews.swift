#if DEBUG
import ApassyMacKit
import SwiftUI

private struct RequestPanelPreview: View {
    let script: FakeTransport.QuestionScript
    @State private var model: QuestionsModel?

    var body: some View {
        Group {
            if let model {
                RequestPanelView(model: model, vaultName: { "Personal" }, simulatedTouchID: true)
            } else {
                ProgressView()
            }
        }
        .task {
            let transport = FakeTransport(questions: script)
            let model = QuestionsModel(
                core: MacCore(transport: transport), hasInlineTouchIDUnlock: true, resultHold: .seconds(300)
            )
            model.start()
            await model.load()
            switch script {
            case .closed:
                if let question = model.question {
                    await transport.simulateClose(question.id)
                    await model.load()
                }
            case .touch, .passphrase, .error, .success, .waitingCore:
                await model.answer(.once)
            case .answers, .production, .queue:
                await model.panelDidShow()
            case .unlockPassphrase:
                await model.usePassphrase()
            case .locked:
                break
            }
            self.model = model
        }
        .task(id: model?.tray.check?.checkID) {
            if script == .success, let model, let check = model.tray.check {
                await model.finishTouch(check.checkID, outcome: .passed)
            }
        }
        .onDisappear { model?.stop() }
    }
}

private struct RequestPanelPreviewPair: View {
    let script: FakeTransport.QuestionScript

    var body: some View {
        VStack(spacing: 16) {
            RequestPanelPreview(script: script).environment(\.colorScheme, .light)
            RequestPanelPreview(script: script).environment(\.colorScheme, .dark)
        }
        .padding(16)
    }
}

#Preview("Answers · Light and Dark") { RequestPanelPreviewPair(script: .answers) }
#Preview("Touch ID · Light and Dark") { RequestPanelPreviewPair(script: .touch) }
#Preview("Passphrase · Light and Dark") { RequestPanelPreviewPair(script: .passphrase) }
#Preview("Touch ID error · Light and Dark") { RequestPanelPreviewPair(script: .error) }
#Preview("Waiting for core · Light and Dark") { RequestPanelPreviewPair(script: .waitingCore) }
#Preview("Success · Light and Dark") { RequestPanelPreviewPair(script: .success) }
#Preview("Closed · Light and Dark") { RequestPanelPreviewPair(script: .closed) }
#Preview("Locked · Light and Dark") { RequestPanelPreviewPair(script: .locked) }
#Preview("Unlock with passphrase · Light and Dark") { RequestPanelPreviewPair(script: .unlockPassphrase) }
#Preview("Production · Light and Dark") { RequestPanelPreviewPair(script: .production) }
#Preview("Queue · Light and Dark") { RequestPanelPreviewPair(script: .queue) }
private struct CredentialPanelPreview: View {
    var picker = false
    var saved = false
    @State private var model: QuestionsModel?

    var body: some View {
        Group {
            if let model {
                RequestPanelView(
                    model: model, vaultName: { "Personal" }, simulatedTouchID: true,
                    credentialPickerInitiallyOpen: picker
                )
            } else {
                ProgressView()
            }
        }
        .padding(16)
        .task {
            let transport = FakeTransport(state: .unlocked)
            await transport.installCredentialQuestions()
            let preview = QuestionsModel(core: MacCore(transport: transport), resultHold: .seconds(300))
            preview.start()
            await preview.load()
            if saved, let question = preview.question {
                await preview.answerCredential(question, values: [
                    SecretInput("synthetic-public-field"), SecretInput("synthetic-secret-field"),
                ])
            }
            model = preview
        }
        .onDisappear { model?.stop() }
    }
}

#Preview("Credential request · Light and Dark") {
    VStack(spacing: 0) {
        CredentialPanelPreview().environment(\.colorScheme, .light)
        CredentialPanelPreview().environment(\.colorScheme, .dark)
    }
}
#Preview("Choose a credential · Light and Dark") {
    VStack(spacing: 0) {
        CredentialPanelPreview(picker: true).environment(\.colorScheme, .light)
        CredentialPanelPreview(picker: true).environment(\.colorScheme, .dark)
    }
}
#Preview("Saved credential · Light and Dark") {
    VStack(spacing: 0) {
        CredentialPanelPreview(saved: true).environment(\.colorScheme, .light)
        CredentialPanelPreview(saved: true).environment(\.colorScheme, .dark)
    }
}
private struct ApprovalCardPreview: View {
    let source: CardSource
    let long: Bool
    var accounts = false
    @State private var model: QuestionsModel?

    var body: some View {
        Group {
            if let model {
                RequestPanelView(model: model, vaultName: { "Personal" }, simulatedTouchID: true)
            } else {
                ProgressView()
            }
        }
        .task {
            let fake = FakeTransport(state: .unlocked)
            await fake.showCards([.fixture(source, long: long, accounts: accounts)])
            let preview = QuestionsModel(core: MacCore(transport: fake))
            preview.start()
            await preview.load()
            model = preview
        }
        .onDisappear { model?.stop() }
    }
}

private struct ApprovalCardPreviewGroup: View {
    let source: CardSource
    var accounts = false

    var body: some View {
        HStack(alignment: .top, spacing: DS.s4) {
            VStack {
                ApprovalCardPreview(source: source, long: false, accounts: accounts)
                ApprovalCardPreview(source: source, long: true, accounts: accounts)
            }
            .environment(\.colorScheme, .light)
            VStack {
                ApprovalCardPreview(source: source, long: false, accounts: accounts)
                ApprovalCardPreview(source: source, long: true, accounts: accounts)
            }
            .environment(\.colorScheme, .dark)
        }
        .padding(DS.s4)
    }
}

#Preview("CLI card") { ApprovalCardPreviewGroup(source: .cli) }
#Preview("Browser card") { ApprovalCardPreviewGroup(source: .browser) }
#Preview("Passkey account choices") { ApprovalCardPreviewGroup(source: .browser, accounts: true) }
#Preview("AutoFill card") { ApprovalCardPreviewGroup(source: .autofill) }
#Preview("Access card") { ApprovalCardPreviewGroup(source: .access) }
#Preview("Mail task") { ApprovalCardPreviewGroup(source: .mail) }
#Preview("Connect request") { ApprovalCardPreviewGroup(source: .connect) }
#Preview("Request from another Mac") { ApprovalCardPreviewGroup(source: .remote) }
#endif
