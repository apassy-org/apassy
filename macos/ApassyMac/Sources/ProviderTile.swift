import SwiftUI

/// The tile of a credential: its provider's letter and color when the service or the name
/// names a known provider, else the symbol of its kind. The palette of the Mac's egui
/// `credential_tile` and the iPhone's `ProviderTileStyle`.
struct ProviderTile: View {
    let name: String
    let service: String
    let kind: String
    let size: CGFloat

    private static let providers: [(needle: String, label: String, rgb: UInt32)] = [
        ("anthropic", "Anthropic", 0xCC785C), ("github", "GitHub", 0x1F2328),
        ("stripe", "Stripe", 0x635BFF), ("cloudflare", "Cloudflare", 0xF48120),
        ("fly.io", "Fly.io", 0x7B3FE4), ("openai", "OpenAI", 0x10A37F),
        ("aws", "AWS", 0x232F3E), ("amazon", "AWS", 0x232F3E),
        ("slack", "Slack", 0x4A154B), ("sentry", "Sentry", 0x362D59),
        ("resend", "Resend", 0x111111), ("netflix", "Netflix", 0xE50914),
    ]

    var body: some View {
        let words = "\(service) \(name)".lowercased()
        let provider = Self.providers.first { words.contains($0.needle) }
        RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
            .fill(fill(words: words, provider: provider?.rgb).gradient)
            .frame(width: size, height: size)
            .overlay {
                Group {
                    if words.contains("postgres") {
                        Image(systemName: "cylinder.split.1x2.fill")
                    } else if let provider {
                        Text(provider.label.prefix(1))
                            .fontWeight(.semibold)
                    } else {
                        Image(systemName: symbol)
                    }
                }
                .font(.system(size: size * 0.46))
                .foregroundStyle(.white)
            }
            .accessibilityHidden(true)
    }

    private func fill(words: String, provider: UInt32?) -> Color {
        if words.contains("postgres") { return Color(rgb: 0x336791) }
        if let provider { return Color(rgb: provider) }
        switch kind {
        case "login": return .blue
        case "api_key": return .orange
        case "ssh_key": return Color(white: 0.25)
        case "database": return .indigo
        default: return .gray
        }
    }

    private var symbol: String {
        switch kind {
        case "login": "person.fill"
        case "api_key": "key.fill"
        case "ssh_key": "terminal.fill"
        case "database": "cylinder.split.1x2.fill"
        default: "asterisk"
        }
    }
}

extension Color {
    init(rgb: UInt32) {
        self.init(red: Double((rgb >> 16) & 0xFF) / 255, green: Double((rgb >> 8) & 0xFF) / 255,
                  blue: Double(rgb & 0xFF) / 255)
    }
}
