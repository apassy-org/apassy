import ApassyMacKit
import SwiftUI

struct ItemAnswersSection: View {
    let actions: ApassyMacKit.ItemActions
    let model: ItemEditModel

    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Toggle(isOn: Binding(
                get: { actions.alwaysAsk },
                set: { on in
                    presentation?.origin = .agentAccess
                    Task { await model.setAlwaysAsk(id: actions.id, revision: actions.revision, on: on) }
                }
            )) {
                Text("Always ask me").frame(maxWidth: .infinity, alignment: .leading)
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            .disabled(model.isWorking)

            R9SectionHeader("Saved answers")
            if actions.answers.isEmpty {
                Text("No saved answers.").foregroundStyle(R9.mut)
            }
            ForEach(actions.answers) { answer in
                HStack(spacing: DS.s3) {
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text(description(answer)).foregroundStyle(R9.fg)
                        Text(answer.scope == "production" ? "Production · \(answer.duration.title)" : answer.duration.title)
                            .font(.system(size: 13))
                            .foregroundStyle(R9.mut)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: DS.s3)
                    Button("Remove") {
                        presentation?.origin = .agentAccess
                        Task {
                            await model.removeAnswer(id: actions.id, revision: actions.revision, answer: answer.id)
                        }
                    }
                    .accessibilityLabel("Remove answer. \(description(answer))")
                    .disabled(model.isWorking)
                    .fixedSize()
                }
            }
        }
        .font(.system(size: 14))
    }

    private func description(_ answer: ItemAnswer) -> String {
        let action = switch answer.action {
        case "read": "reading"
        case "change": "changes"
        case "deploy": "deploys"
        case "delete": "deleting or irreversible actions"
        default: answer.action
        }
        return "Allow \(action) in \(answer.project)"
    }
}

/// The settings that came back with a restored vault. Agents wait until the owner confirms them.
struct ItemReviewSection: View {
    /// The owner check of the review. The list that scrolls the card can scroll to this identity.
    static let checkAnchor = "review-owner-check"
    let actions: ApassyMacKit.ItemActions
    let settings: ItemReviewSettings
    let model: ItemEditModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            R9DetailRow {
                HStack(alignment: .top, spacing: DS.s3) {
                    Icon(name: "circle-alert").foregroundStyle(R9.warn)
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text("Review after restore")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(R9.fg)
                            .accessibilityAddTraits(.isHeader)
                        Text("Agents cannot use this credential before you confirm it.")
                            .font(.system(size: 13))
                            .foregroundStyle(R9.mut)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
            R9DetailValueRow(label: "Declaration", value: settings.declaration ?? "None")
            R9DetailValueRow(
                label: "Environment variable", value: settings.variable ?? "None", mono: settings.variable != nil
            )
            if let field = settings.variableField {
                R9DetailValueRow(label: "Variable value", value: field)
            }
            R9DetailValueRow(label: "Connector", value: settings.connector ?? "None")
            R9DetailRow {
                VStack(alignment: .leading, spacing: DS.s2) {
                    if let message = model.reviewMessage {
                        Text(message)
                            .font(.system(size: 14))
                            .foregroundStyle(R9.warn)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if model.isConfirmingReview, let check = model.ownerCheck,
                       check.item.flatMap(Int64.init(exactly:)) == actions.id {
                        ItemOwnerCheck(check: check, model: model)
                            .id(Self.checkAnchor)
                    } else {
                        Button("Confirm") {
                            Task {
                                await model.confirmReview(
                                    id: actions.id, revision: actions.revision, digest: settings.digest
                                )
                            }
                        }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .disabled(model.isWorking)
                    }
                }
            }
        }
    }
}
