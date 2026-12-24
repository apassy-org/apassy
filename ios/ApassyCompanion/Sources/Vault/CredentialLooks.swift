import ApassyVaultKit
import CryptoKit
import Foundation

/// A name inside a longer text.
enum WholeWord {
    /// Where `word` is a word of its own, in any case: in "github.com", "STRIPE_KEY" and "GitHubToken",
    /// but not "linear" in "Nonlinear" or "app" in "happy".
    static func ranges(of word: String, in text: String) -> [Range<String.Index>] {
        guard !word.isEmpty else { return [] }
        var found: [Range<String.Index>] = []
        var start = text.startIndex
        while let range = text.range(of: word, options: .caseInsensitive, range: start..<text.endIndex) {
            start = range.upperBound
            let before = range.lowerBound > text.startIndex ? text[text.index(before: range.lowerBound)] : nil
            let after = range.upperBound < text.endIndex ? text[range.upperBound] : nil
            let first = text[range.lowerBound]
            let last = text[text.index(before: range.upperBound)]
            // "myGitHub", "GitHubToken": a capital after a small letter starts a word.
            let begins = before.map { !$0.isLetter || ($0.isLowercase && first.isUppercase) } ?? true
            let ends = after.map { !$0.isLetter || (last.isLowercase && $0.isUppercase) } ?? true
            if begins, ends { found.append(range) }
        }
        return found
    }
}

/// What the tile of a credential shows: the tile of its provider when the provider (else the service)
/// names a known one, or else the title does, or else the tile of its kind. The Mac's
/// `credential_tile` looks in both at once; here the mark of a company needs its whole name, and the
/// title does not win over the provider.
struct ProviderTileStyle: Equatable, Sendable {
    enum Mark: Equatable, Sendable {
        /// The mark of the provider: the name of an image in Assets.xcassets/Marks (Simple Icons).
        case brand(String)
        /// The first letter of a provider without a mark in Simple Icons.
        case letter(String)
        /// The symbol of the kind on the color of the kind.
        case kind(ItemKind)
    }

    let mark: Mark
    /// The color of the tile as 0xRRGGBB; nil for a kind tile (the color of the kind).
    let rgb: UInt32?

    /// The color at the lower right corner; nil for a tile of one color.
    var endRGB: UInt32? { mark == .brand("mark-stripe") ? 0x1D5DE3 : nil }

    /// The color of the mark.
    var ink: UInt32 {
        guard case .brand(let name) = mark else { return 0xFFFFFF }
        return Self.providers.first { $0.asset == name }?.ink ?? 0xFFFFFF
    }

    private struct Provider {
        let needle: String
        let label: String
        /// nil: Simple Icons has no mark, so the tile shows the letter.
        let asset: String?
        let rgb: UInt32
        var ink: UInt32 = 0xFFFFFF
    }

    /// The providers of the Mac, in its order: a word to look for, the label, the mark, and the
    /// colors of the design. PostgreSQL is first: a host of another provider does not hide it.
    private static let providers: [Provider] = [
        Provider(needle: "postgres", label: "PostgreSQL", asset: "mark-postgresql", rgb: 0x336791),
        Provider(needle: "postgresql", label: "PostgreSQL", asset: "mark-postgresql", rgb: 0x336791),
        Provider(needle: "supabase", label: "Supabase", asset: "mark-supabase", rgb: 0x0C3329, ink: 0x53E9B1),
        Provider(needle: "anthropic", label: "Anthropic", asset: "mark-anthropic", rgb: 0xCC785C, ink: 0xFFF4E8),
        Provider(needle: "github", label: "GitHub", asset: "mark-github", rgb: 0xF5F5F5, ink: 0x111111),
        Provider(needle: "stripe", label: "Stripe", asset: "mark-stripe", rgb: 0x428DFF),
        Provider(needle: "cloudflare", label: "Cloudflare", asset: "mark-cloudflare", rgb: 0xFFF3E6, ink: 0xEF700C),
        Provider(needle: "vercel", label: "Vercel", asset: "mark-vercel", rgb: 0x111111),
        Provider(needle: "linear", label: "Linear", asset: "mark-linear", rgb: 0x384554, ink: 0xF4F7FF),
        Provider(needle: "fly.io", label: "Fly.io", asset: "mark-flydotio", rgb: 0x24175B),
        Provider(needle: "openai", label: "OpenAI", asset: nil, rgb: 0x10A37F),
        Provider(needle: "aws", label: "AWS", asset: nil, rgb: 0x232F3E),
        Provider(needle: "amazon", label: "AWS", asset: nil, rgb: 0x232F3E),
        Provider(needle: "slack", label: "Slack", asset: nil, rgb: 0x4A154B),
        Provider(needle: "sentry", label: "Sentry", asset: "mark-sentry", rgb: 0x402322, ink: 0xFF967E),
        Provider(needle: "resend", label: "Resend", asset: "mark-resend", rgb: 0x111111),
        Provider(needle: "netflix", label: "Netflix", asset: "mark-netflix", rgb: 0x141414, ink: 0xE50914),
    ]

    /// Every image that a tile can ask for.
    static var assets: [String] { providers.compactMap(\.asset) }

    static func of(provider: String?, title: String, kind: ItemKind) -> ProviderTileStyle {
        if let known = known(in: provider ?? "") ?? known(in: title) {
            return ProviderTileStyle(mark: known.asset.map { .brand($0) } ?? .letter(letter(known.label)), rgb: known.rgb)
        }
        return ProviderTileStyle(mark: .kind(kind), rgb: nil)
    }

    private static func known(in text: String) -> Provider? {
        providers.first { !WholeWord.ranges(of: $0.needle, in: text).isEmpty }
    }

    /// The tile of a row, as the Mac's `provider.unwrap_or(service)`: the provider of its
    /// declaration, else its service. The core puts the service in the subtitle of an API key, an
    /// SSH key without a public key, and another kind; the subtitle of a login or a database is a
    /// username or a host, and that of an SSH key a public key, which name no provider.
    static func of(_ row: ItemRow) -> ProviderTileStyle {
        // The service of a structured item is its type, and "Amazon card" is no credential of AWS.
        if R9TemplateType(row).template != nil { return ProviderTileStyle(mark: .kind(row.kind), rgb: nil) }
        return of(provider: row.provider ?? service(row), title: row.title, kind: row.kind)
    }

    /// The service in the subtitle of a row, or nil when the subtitle is something else.
    static func service(_ row: ItemRow) -> String? {
        let subtitle = row.subtitle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !subtitle.isEmpty else { return nil }
        switch row.kind {
        case .apiKey, .custom: return subtitle
        case .sshKey: return publicKeyPrefixes.contains { subtitle.hasPrefix($0) } ? nil : subtitle
        case .login, .database: return nil
        }
    }

    /// The first word of an OpenSSH public key.
    private static let publicKeyPrefixes = ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"]

    /// The first letter or digit, upper case; "?" when there is none.
    static func letter(_ name: String) -> String {
        name.first(where: { $0.isLetter || $0.isNumber }).map { String($0).uppercased() } ?? "?"
    }
}

/// The lines and the marks of a credential in lists and in its header (ADR 0026 §1).
enum CredentialLooks {
    /// The line under the title in a list, as on the Mac: the username of a login or a database,
    /// else the kind.
    static func detailLine(_ row: ItemRow) -> String {
        if row.kind == .login || row.kind == .database, !row.subtitle.isEmpty { return row.subtitle }
        return typeLabel(row)
    }

    /// "Stripe · API key" under the name in the header; the type alone without a provider, or when
    /// the name says the provider already.
    static func headerLine(_ row: ItemRow) -> String {
        let named = row.provider.map { row.title.range(of: $0, options: .caseInsensitive) != nil } ?? false
        return [named ? nil : row.provider, typeLabel(row)].compactMap { $0 }.filter { !$0.isEmpty }
            .joined(separator: " · ")
    }

    /// "API key · Production" under the name in a move.
    static func moveLine(_ row: ItemRow) -> String {
        [headerLine(row), row.production == true ? "Production" : nil].compactMap { $0 }.joined(separator: " · ")
    }

    /// "Stripe · Payments" as its name and the rest, for the two inks of a list.
    static func titleParts(_ title: String) -> (name: String, rest: String?) {
        guard let dot = title.range(of: " · "), dot.lowerBound != title.startIndex, dot.upperBound != title.endIndex
        else { return (title, nil) }
        return (String(title[..<dot.lowerBound]), String(title[dot.upperBound...]))
    }

    /// The line under the title in a list beside its place: the username of a login or a database.
    /// The type shows only without a place, because the tile says it.
    static func rowDetail(_ row: ItemRow, hasPlace: Bool) -> String? {
        let named = (row.kind == .login || row.kind == .database) && !row.subtitle.isEmpty
        return named || !hasPlace ? detailLine(row) : nil
    }

    /// The type of an SSH key, from the public key that its row has: "Ed25519".
    static func sshKeyType(_ row: ItemRow) -> String? {
        row.kind == .sshKey ? sshKeyType(publicKey: row.subtitle) : nil
    }

    static func sshKeyType(publicKey: String) -> String? {
        switch publicKey.split(separator: " ").first {
        case "ssh-ed25519"?: "Ed25519"
        case "ssh-rsa"?: "RSA"
        case "sk-ssh-ed25519@openssh.com"?: "Ed25519-SK"
        case let word? where word.hasPrefix("ecdsa-"): "ECDSA"
        case let word? where word.hasPrefix("sk-ecdsa-"): "ECDSA-SK"
        default: nil
        }
    }

    /// "SHA256:…" of an OpenSSH public key, as `ssh-keygen -l` writes it.
    static func fingerprint(publicKey: String) -> String? {
        let words = publicKey.split(separator: " ")
        guard sshKeyType(publicKey: publicKey) != nil, words.count > 1, let blob = Data(base64Encoded: String(words[1]))
        else { return nil }
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + digest.replacingOccurrences(of: "=", with: "")
    }

    /// The short plain value at the end of a row: the last month of a card, the last year of a
    /// document. Protected fields never come here.
    static func trailing(_ detail: ItemDetail) -> String? {
        switch detail.template {
        case .card?: shown("Expiry", of: detail)
        // The stored date starts with its year.
        case .identity?: detail.templateValue("Expires").flatMap { Int($0.prefix(4)) }.map(String.init)
        case .file?: shown(R9TemplateFile.sizeLabel, of: detail)
        default: nil
        }
    }

    private static func shown(_ label: String, of detail: ItemDetail) -> String? {
        guard let value = detail.templateValue(label), !value.isEmpty else { return nil }
        return detail.template?.fields.first { $0.label == label }?.display(value)
    }

    /// "Payment card" for a structured item, else the kind.
    static func typeLabel(_ row: ItemRow) -> String {
        R9TemplateType(row).template?.marker ?? row.kind.label
    }

    /// The SF Symbol of a structured item, else of the kind.
    static func symbol(_ row: ItemRow) -> String {
        R9TemplateType(row).template?.symbol ?? row.kind.symbol
    }

    /// A small tag of the header.
    struct Cap: Equatable, Sendable, Identifiable {
        let label: String
        /// The one red mark: production.
        let red: Bool

        var id: String { label }
    }

    /// The environment cap of the header, as the Mac's: a red "Production", or the environment in
    /// gray, when the owner or a signal set it. A default or a value from usage shows none.
    static func environmentCap(_ detail: ItemDetail) -> Cap? {
        guard let environment = detail.environment, detail.environmentSource?.isConfirmed == true else {
            // An older core has no environment: the row still says production.
            return detail.environment == nil && detail.row.production == true ? Cap(label: "Production", red: true) : nil
        }
        return Cap(label: environment.label, red: environment == .production)
    }
}

/// "Always ask me" and the environment of a credential (ADR 0025 §3b, contract section 5.11). The
/// core does not check the owner: a change that makes the bouncer less careful needs the owner
/// check in the app first; a stricter change does not.
enum CredentialOptions {
    /// What the environment picker shows: the environment that the owner or a signal set, or nil
    /// ("Not set" without a declaration, "Not confirmed" for a default or a value from usage).
    static func shownEnvironment(_ detail: ItemDetail) -> CredentialEnvironment? {
        guard detail.environmentSource?.isConfirmed == true else { return nil }
        return detail.environment
    }

    /// The text of the picker when no environment is shown.
    static func unsetLabel(_ detail: ItemDetail) -> String {
        detail.environment == nil ? "Not set" : "Not confirmed"
    }

    /// Turning "Always ask me" off makes each use wait less: the owner check first. On is stricter.
    static func alwaysAskNeedsOwner(from current: Bool, to new: Bool) -> Bool {
        current && !new
    }

    /// Whether choosing `new` needs the owner check first. As on the Mac (contract ios-core-v1
    /// §5.11), every environment but production does: the owner, not a passer-by with an unlocked
    /// iPhone, says that a credential is not production. A credential without a declaration needs
    /// the check for any choice, production too: the Mac saves the first declaration only after
    /// the owner check, so no value counts as the owner's without it.
    static func environmentNeedsOwner(_ detail: ItemDetail, to new: CredentialEnvironment) -> Bool {
        detail.environment == nil || new != .production
    }

    /// The core has the options of a credential (contract section 5.11). An older core sends no
    /// "Always ask me": the screen then shows no Options group.
    static func isAvailable(_ detail: ItemDetail) -> Bool {
        detail.alwaysAsk != nil
    }
}
