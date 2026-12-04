import SwiftUI

/// Calibration and learning (ADR 0026 §2, ADR 0009): what ran without the owner, the
/// remembered patterns, the threshold calibration with its proposal, and the candidate
/// brain. Learning never changes the hard rules or the production rule.
struct BouncerLearningSections: View {
    let model: BouncerModel
    let learning: BouncerData.Learning

    var body: some View {
        patternsSection(learning.patterns ?? [])
        if let calibration = learning.calibration {
            calibrationSection(calibration)
        }
        if let models = learning.models {
            modelsSection(models)
        }
    }

    // MARK: Patterns

    /// The remembered patterns, the learning that the owner sees and undoes. The weekly
    /// counts stay in Decisions.
    private func patternsSection(_ patterns: [BouncerData.Learning.Pattern]) -> some View {
        Section {
            if let error = learning.error {
                BouncerWarning(text: error, tone: "critical")
            } else if patterns.isEmpty {
                Text("No remembered pattern yet. “Approve and remember” in a decision teaches one.")
                    .foregroundStyle(.secondary)
            }
            ForEach(patterns) { pattern in
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(pattern.display)
                            .font(.body.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .help(pattern.display)
                        Text(pattern.meta).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(pattern.state)
                        .font(.caption)
                        .foregroundStyle(SettingsData.color(pattern.tone))
                    Button {
                        model.removing = pattern
                    } label: {
                        Label("Remove Pattern", systemImage: "minus.circle")
                    }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Remove Pattern")
                }
                .contextMenu {
                    Button("Remove Pattern…", role: .destructive) { model.removing = pattern }
                }
            }
        } header: {
            Text("Remembered Patterns")
        } footer: {
            Text("A pattern covers one agent, one project, and one set of credentials. It runs without a prompt after 3 approvals; one denial blocks it; 30 days without use end it. Learning never changes the hard rules or the production rule.")
        }
        .id("learning")
    }

    // MARK: Calibration

    private func calibrationSection(_ calibration: BouncerData.Learning.Calibration) -> some View {
        Section {
            LabeledContent {
                HStack {
                    Text(calibration.level).foregroundStyle(.secondary)
                    if calibration.custom {
                        Button("Reset to 75%") { act("bouncer_reset") }
                            .help("Back to the default threshold")
                    }
                    Button("Compute Proposal") { act("bouncer_compute") }
                }
            } label: {
                Text("Match threshold")
                Text(calibration.since)
            }
            if let proposal = calibration.proposal {
                VStack(alignment: .leading, spacing: 6) {
                    Label {
                        Text(proposal.text)
                    } icon: {
                        Image(systemName: proposal.valid ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(proposal.valid ? .green : .orange)
                    }
                    Text(proposal.detail).font(.callout).foregroundStyle(.secondary)
                    HStack {
                        Spacer()
                        Button("Dismiss") { act("bouncer_proposal_dismiss") }
                        if proposal.valid {
                            Button(proposal.apply) { act("bouncer_apply") }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                }
            }
        } header: {
            Text("Threshold Calibration")
        } footer: {
            Text("Apassy can propose a lower threshold from your decisions. A proposal is valid only if a replay of your past decisions allows nothing that you denied. Nothing changes until you apply it.")
        }
        .id("calibration")
    }

    // MARK: Candidate brain

    private func modelsSection(_ models: BouncerData.Learning.Models) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                lines(models.candidateLines)
                if let warning = models.warning {
                    BouncerWarning(text: warning, tone: "warning")
                }
                if let placing = models.placing {
                    ProgressView { Text(placing) }.controlSize(.small)
                }
                if models.candidate != nil || models.upload {
                    HStack {
                        Spacer()
                        if models.upload {
                            Button("Upload Head Sets") { act("bouncer_upload") }
                                .disabled(!models.canUpload)
                        }
                        if models.candidate != nil {
                            Button("Promote…") { act("bouncer_promote") }
                                .buttonStyle(.borderedProminent)
                                .disabled(!models.canPromote)
                        }
                    }
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                lines(models.trainingLines)
                if models.training {
                    ProgressView().progressViewStyle(.linear)
                }
                HStack {
                    Spacer()
                    if models.training {
                        Button("Stop Training", role: .destructive) { act("bouncer_train_stop") }
                    } else {
                        Button("Train a Candidate") { act("bouncer_train") }
                            .disabled(!models.canTrain)
                    }
                }
            }
            VStack(alignment: .leading, spacing: 6) {
                ForEach(models.activeLines, id: \.self) { Text($0) }
                if let warning = models.activeWarning {
                    BouncerWarning(text: warning, tone: "warning")
                }
                if let rollBack = models.rollBack {
                    HStack {
                        Spacer()
                        Button("\(rollBack)…", role: .destructive) { act("bouncer_roll_back") }
                    }
                }
            }
        } header: {
            Text("Candidate Brain")
        } footer: {
            Text("A candidate decides in shadow mode, with no effect. You promote it by hand. A promotion and a rollback need your passphrase or Touch ID.")
        }
        .id("models")
    }

    private func lines(_ lines: [String]) -> some View {
        ForEach(Array(lines.enumerated()), id: \.offset) { index, line in
            Text(line)
                .font(index == 0 ? .body : .callout)
                .foregroundStyle(index == 0 ? .primary : .secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func act(_ method: String) {
        Task { await model.act(method) }
    }
}
