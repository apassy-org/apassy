import ApassyMacKit
import SwiftUI

struct ModelInstallSection: View {
    let progress: ModelInstallProgress?
    let model: SettingsModel

    @Environment(\.openURL) private var openURL
    @State private var info: ModelInstallInfo?
    @State private var confirmInstall = false

    var body: some View {
        // The section always exists, so its task loads the install info; it has rows
        // and a header only when there is something to show.
        Section {
            if hasContent { content }
        } header: {
            if hasContent { Text("Local model") }
        }
        .task(id: progress) { info = await model.modelInstallInfo() }
        .confirmationDialog("Install the local model?", isPresented: $confirmInstall, titleVisibility: .visible) {
            Button(progress?.state == .failed ? "Try Again" : "Install") { Task { await model.setModelInstall() } }
        } message: {
            if let info {
                Text(info.weightsOnly == true
                    ? "Apassy downloads about \(size(info.downloadBytes)) of model weights."
                    : "Apassy downloads Python packages and about \(size(info.downloadBytes)) of model weights.")
            }
        }
    }

    /// No empty section: a model managed outside Apassy has nothing to install here.
    private var hasContent: Bool {
        switch progress?.state {
        case .installing, .cancelling, .done, .failed: return true
        case .idle, nil:
            guard let info else { return false }
            return info.canInstall || info.spaceProblem != nil || info.detail != nil
                || info.installed != nil || info.log != nil
        }
    }

    private var offersInstall: Bool {
        progress?.state == .idle || progress?.state == .failed || progress == nil
    }

    @ViewBuilder
    private var content: some View {
        switch progress?.state {
        case .installing:
            installing
        case .cancelling:
            LabeledContent("Stopping the installation") { ProgressView().controlSize(.small) }
        case .done:
            Text("The local model is installed.")
        case .failed:
            Text(progress?.reason ?? "Apassy could not install the local model.")
                .foregroundStyle(Color.productionText)
        case .idle, nil:
            EmptyView()
        }
        if let info {
            if let installed = info.installed, progress?.state != .installing {
                LabeledContent("Model") { Text(verbatim: installed.name) }
                if let bytes = installed.bytes {
                    LabeledContent("Size", value: size(bytes))
                }
            }
            if offersInstall, info.canInstall || info.spaceProblem != nil {
                LabeledContent("Download") {
                    Text(info.weightsOnly == true
                        ? "About \(size(info.downloadBytes)) of model weights"
                        : "Python packages and about \(size(info.downloadBytes)) of model weights")
                        .foregroundStyle(.secondary)
                }
                if let needed = info.neededBytes {
                    LabeledContent("Space needed", value: size(needed))
                }
                LabeledContent("Free space", value: info.availableBytes.map { size($0, roundDown: true) } ?? "Unknown")
                if let space = info.spaceProblem {
                    Text(verbatim: space).foregroundStyle(Color.productionText)
                }
                LabeledContent("Installation") {
                    // A Yes/No confirmation is not more input: no ellipsis.
                    Button(progress?.state == .failed ? "Try Again" : "Install") { confirmInstall = true }
                        .disabled(!info.canInstall || model.action != nil)
                }
            } else if let detail = info.detail, progress?.state != .installing {
                Text(verbatim: detail).foregroundStyle(.secondary)
            }
            if let log = info.log {
                LabeledContent("Installation log") {
                    Button("Show Log") { openURL(URL(fileURLWithPath: log)) }
                }
            }
        }
    }

    /// The step on one line with Cancel, the bar on its own row, so Cancel keeps its
    /// size at every window width.
    private var installing: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            HStack(alignment: .firstTextBaseline, spacing: DS.s3) {
                Text(verbatim: progress?.label ?? "Preparing")
                    .lineLimit(1)
                    .truncationMode(.tail)
                Spacer(minLength: DS.s2)
                if let step = progress?.step, let total = progress?.total, total > 0 {
                    Text("Step \(step) of \(total)")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .fixedSize()
                }
                Button("Cancel") { Task { await model.cancelModelInstall() } }
                    .fixedSize()
                    .accessibilityLabel("Cancel Model Installation")
            }
            if let step = progress?.step, let total = progress?.total, total > 0 {
                ProgressView(value: Double(max(step - 1, 0)), total: Double(total))
                    .progressViewStyle(.linear)
                    .accessibilityLabel("Installation progress")
                    .accessibilityValue("Step \(step) of \(total)")
            } else {
                ProgressView()
                    .progressViewStyle(.linear)
                    .accessibilityLabel("Installation progress")
            }
        }
        .padding(.vertical, DS.s1)
    }

    private func size(_ bytes: Int64, roundDown: Bool = false) -> String {
        ModelInstallSize.text(bytes, roundDown: roundDown)
    }
}
