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
                    .accessibilityLabel("Remove answer for \(answer.project)")
                    .disabled(model.isWorking)
                    .fixedSize()
                } label: {
                    Text(answer.project)
                    Text(description(answer))
                }
            }
        }
    }

    private func description(_ answer: ItemAnswer) -> String {
        if answer.scope == "production" { return "Production · \(answer.duration.title)" }
        return answer.duration.title
    }
}

struct ItemReviewSection: View {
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
                Text("Review these settings before you let agents use this credential.")
                    .foregroundStyle(.secondary)
            }
            LabeledContent("Declaration", value: settings.declaration ?? "None")
            LabeledContent("Environment variable", value: settings.variable ?? "None")
            LabeledContent("Connector", value: settings.connector ?? "None")
            Button("Confirm") {
                Task { await model.confirmReview(id: actions.id, revision: actions.revision) }
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.isWorking)
        }
    }
}
