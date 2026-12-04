import AppKit
import ApassyMacKit
import SwiftUI

struct AgentTokenView: View {
    let token: AgentSetupToken
    let command: String?
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Text("Use this token in your MCP client. Apassy shows it one time.")
            HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                Text(token.text)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .privacySensitive()
                Spacer()
                Button(copied ? "Copied" : "Copy Token") {
                    copyToken()
                }
                .accessibilityLabel("Copy Token")
            }
            if let command, let configuration = configuration(command: command) {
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
    }

    private func configuration(command: String) -> String? {
        let value = [
            "mcpServers": ["apassy": ["command": command, "env": ["APASSY_AGENT_TOKEN": token.text]]]
        ]
        guard let json = try? JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys])
        else { return nil }
        return String(decoding: json, as: UTF8.self)
    }

    private func copyToken() {
        let item = NSPasteboardItem()
        item.setString(token.text, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        let clipboard = NSPasteboard.general
        clipboard.clearContents()
        guard clipboard.writeObjects([item]) else { return }
        let changeCount = clipboard.changeCount
        copied = true
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(90))
            if NSPasteboard.general.changeCount == changeCount {
                NSPasteboard.general.clearContents()
            }
        }
    }
}
