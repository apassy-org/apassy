import ApassyMacKit
import SwiftUI

struct ModelInstallSection: View {
    let progress: ModelInstallProgress?
    let model: SettingsModel

    @Environment(\.openURL) private var openURL
    @State private var info: ModelInstallInfo?
    @State private var confirmInstall = false

    var body: some View {
        Section("Local model") {
            switch progress?.state {
            case .installing:
                LabeledContent(progress?.label ?? "Prepare") {
                    if let step = progress?.step, let total = progress?.total, total > 0 {
                        ProgressView(value: Double(step - 1), total: Double(total))
                            .accessibilityLabel("Installation progress")
                            .accessibilityValue("Step \(step) of \(total)")
                        Text("Step \(step) of \(total)")
                            .monospacedDigit().foregroundStyle(.secondary)
                    } else {
                        ProgressView().controlSize(.small)
                    }
                    Button("Cancel") { change(cancel: true) }
                        .disabled(model.action != nil)
                }
            case .cancelling:
                LabeledContent("Cancel installation") { ProgressView().controlSize(.small) }
            case .done:
                Text("The model is installed.")
            case .failed:
                Text(progress?.reason ?? "Apassy could not install the model.")
                    .foregroundStyle(Color.productionText)
            case .idle, nil:
                EmptyView()
            }
            if let info {
                if info.canInstall && (progress?.state == .idle || progress?.state == .failed) {
                    LabeledContent("Download") {
                        Text("About \(size(info.downloadBytes)) for weights, plus Python packages")
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent("Free disk space", value: info.availableBytes.map { size($0) } ?? "Unknown")
                    Button(progress?.state == .failed ? "Retry…" : "Install…") { confirmInstall = true }
                        .disabled(model.action != nil)
                } else if let detail = info.detail {
                    Text(verbatim: detail).foregroundStyle(.secondary)
                }
                if let log = info.log {
                    Button("Show Log") { openURL(URL(fileURLWithPath: log)) }
                }
            }
        }
        .task(id: progress) { info = await model.modelInstallInfo() }
        .confirmationDialog("Install the local model?", isPresented: $confirmInstall, titleVisibility: .visible) {
            Button("Install") { change() }
        } message: {
            if let info {
                Text("The model weights use about \(size(info.downloadBytes)) of data. Apassy also downloads Python packages.")
            }
        }
    }

    private func change(cancel: Bool = false) {
        Task { await model.setModelInstall(cancel: cancel) }
    }

    private func size(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .decimal)
    }
}
