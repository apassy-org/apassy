import AppKit
import ApassyMacKit
import SwiftUI

struct AgentTokenView: View {
    let token: AgentSetupToken
    let command: String?
    @State private var displayToken = ""
    @State private var configuration: String?
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Text("Use this token in your MCP client. Apassy shows it one time.")
            HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                Text(displayToken)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .privacySensitive()
                Spacer()
                Button(copied ? "Copied" : "Copy Token") {
                    copyToken()
                }
                .accessibilityLabel("Copy Token")
                .disabled(displayToken.isEmpty)
            }
            if let configuration {
                Text("MCP configuration").font(.headline)
                ScrollView {
                    Text(configuration)
                        .font(.system(.callout, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .privacySensitive()
                }
                .frame(maxHeight: 140)
            }
        }
        .onAppear {
            let text = token.text
            displayToken = text
            configuration = command.flatMap { makeConfiguration(command: $0, token: text) }
        }
        .onDisappear {
            displayToken = ""
            configuration = nil
            copied = false
            token.clear()
        }
    }

    private func makeConfiguration(command: String, token: String) -> String? {
        let value = [
            "mcpServers": ["apassy": ["command": command, "env": ["APASSY_AGENT_TOKEN": token]]]
        ]
        guard let json = try? JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys])
        else { return nil }
        return String(decoding: json, as: UTF8.self)
    }

    private func copyToken() {
        let item = NSPasteboardItem()
        item.setString(displayToken, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let clipboard = NSPasteboard.general
        clipboard.clearContents()
        guard clipboard.writeObjects([item]) else { return }
        let changeCount = clipboard.changeCount
        copied = true
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(30))
            if NSPasteboard.general.changeCount == changeCount {
                NSPasteboard.general.clearContents()
            }
        }
    }
}
