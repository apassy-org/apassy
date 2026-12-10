#if DEBUG
import ApassyMacKit
import SwiftUI

private struct ModelInstallPreview: View {
    let state: ModelInstallProgress.State
    var lowDisk = false
    var width: CGFloat = 560
    @State private var model: SettingsModel?

    var body: some View {
        Form {
            if let model {
                ModelInstallSection(progress: model.snapshot?.approvals.install, model: model)
            } else {
                ProgressView()
            }
        }
        .formStyle(.grouped)
        .frame(width: width, height: 280)
        .task {
            let fake = FakeTransport(state: .unlocked)
            await fake.configureModelInstallPreview(state, lowDisk: lowDisk)
            let model = SettingsModel(core: MacCore(transport: fake))
            await model.show()
            self.model = model
        }
    }
}

private struct ModelInstallPreviewPicker: View {
    private let states: [ModelInstallProgress.State] = [.idle, .installing, .cancelling, .failed, .done]
    @State private var state: ModelInstallProgress.State = .idle

    var body: some View {
        VStack {
            Picker("State", selection: $state) {
                ForEach(states, id: \.self) { state in
                    Text(state.rawValue.capitalized).tag(state)
                }
            }
            .pickerStyle(.segmented)
            .padding()
            ModelInstallPreview(state: state).id(state)
        }
    }
}

#Preview("Model install · light") {
    ModelInstallPreviewPicker().preferredColorScheme(.light)
}

#Preview("Model install · dark") {
    ModelInstallPreviewPicker().preferredColorScheme(.dark)
}

#Preview("Model install · low disk") {
    ModelInstallPreview(state: .idle, lowDisk: true)
}

#Preview("Model install · narrow and wide") {
    VStack {
        ModelInstallPreview(state: .installing, width: 480)
        ModelInstallPreview(state: .installing, width: 900)
    }
}
#endif
