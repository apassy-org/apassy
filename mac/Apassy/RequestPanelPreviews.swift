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
#endif
