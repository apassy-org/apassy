import ApassyMacKit
import SwiftUI

struct ItemAnswersSection: View {
    let actions: ApassyMacKit.ItemActions
    let model: ItemEditModel

    var body: some View {
        Section("Answers") {
            Toggle("Always ask me", isOn: Binding(
                get: { actions.alwaysAsk },
                set: { on in
                    Task { await model.setAlwaysAsk(id: actions.id, revision: actions.revision, on: on) }
                }
            ))
            .disabled(model.isWorking)

            if actions.answers.isEmpty {
                Text("No saved answers.").foregroundStyle(.secondary)
            }
            ForEach(actions.answers) { answer in
                LabeledContent {
                    Button("Remove") {
                        Task {
                            await model.removeAnswer(id: actions.id, revision: actions.revision, answer: answer.id)
                        }
                    }
                    .accessibilityLabel("Remove answer. \(description(answer))")
                    .disabled(model.isWorking)
                    .fixedSize()
                } label: {
                    Text(description(answer))
                    Text(answer.scope == "production" ? "Production · \(answer.duration.title)" : answer.duration.title)
                }
            }
        }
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

struct ItemReviewSection: View {
    static let checkAnchor = "review-owner-check"
    let actions: ApassyMacKit.ItemActions
    let settings: ItemReviewSettings
    let model: ItemEditModel

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: DS.s2) {
                Label {
                    Text("Review after restore").font(.headline)
                } icon: {
                    Icon(name: "circle-alert").foregroundStyle(Color.warningText)
                }
                Text("Agents cannot use this credential before you confirm it.")
                    .foregroundStyle(.secondary)
            }
            LabeledContent("Declaration", value: settings.declaration ?? "None")
            LabeledContent("Environment variable") {
                VStack(alignment: .trailing, spacing: DS.s0_5) {
                    Text(settings.variable ?? "None")
                    if let field = settings.variableField {
                        Text(field).font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            LabeledContent("Connector", value: settings.connector ?? "None")
            if let message = model.reviewMessage {
                Text(message).foregroundStyle(Color.warningText)
            }
            if model.isConfirmingReview, let check = model.ownerCheck,
               check.item.flatMap(Int64.init(exactly:)) == actions.id {
                ItemOwnerCheck(check: check, model: model)
                    .id(Self.checkAnchor)
            } else {
                Button("Confirm") {
                    Task { await model.confirmReview(id: actions.id, revision: actions.revision, digest: settings.digest) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isWorking)
            }
        }
    }
}
