import AppKit
import ApassyMacKit
import SwiftUI

struct CredentialRequestBody: View {
    let question: Question
    @Binding var values: [Int: String]
    @FocusState private var focusedField: Int?

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            let use = question.remoteDevice.map {
                "These credentials will be sent to \($0) for \(question.agent)."
            } ?? question.project.map {
                "\(question.agent) can use it in \($0.label) after you save."
            } ?? "\(question.agent) can use it after you save."
            Text(verbatim: [question.purpose, use].compactMap { $0 }.joined(separator: " "))
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            if (question.fields?.count ?? 0) > 4 {
                ScrollView { fields }.frame(height: 248)
            } else {
                fields
            }
            if let source = question.whereToGet, !source.isEmpty {
                Text(verbatim: "Get it at \(source.prefix(200)). Apassy opens no links.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear {
            if NSApp.keyWindow?.identifier == RequestPanelController.windowID { focusFirstEmptyField() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { event in
            if (event.object as? NSWindow)?.identifier == RequestPanelController.windowID { focusFirstEmptyField() }
        }
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            ForEach(Array((question.fields ?? []).enumerated()), id: \.offset) { index, field in
                let value = Binding(get: { values[index, default: ""] }, set: { values[index] = $0 })
                CredentialFieldBlock(field: field, value: value, focus: $focusedField, index: index)
            }
        }
    }

    private func focusFirstEmptyField() {
        guard focusedField == nil else { return }
        focusedField = question.fields?.indices.first {
            values[$0, default: ""].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }
}

private struct CredentialFieldBlock: View {
    let field: RequestField
    @Binding var value: String
    let focus: FocusState<Int?>.Binding
    let index: Int

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            HStack(spacing: DS.s1) {
                Text(verbatim: field.label).font(.callout.weight(.medium))
                if let name = field.envName {
                    Text(verbatim: name).font(.caption.monospaced()).foregroundStyle(.secondary)
                }
            }
            .accessibilityHidden(true)
            Group {
                if field.secret {
                    SecureField("", text: $value).focused(focus, equals: index)
                } else {
                    TextField("", text: $value).focused(focus, equals: index)
                }
            }
            .textFieldStyle(.roundedBorder)
            .accessibilityLabel(Text(verbatim: field.label))
            .accessibilityHint(Text(verbatim: hint))
        }
    }

    private var hint: String {
        [field.envName.map { "Variable \($0)" }, field.secret ? "Secret" : nil]
            .compactMap { $0 }.joined(separator: ". ")
    }
}
