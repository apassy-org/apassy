import Foundation

public enum SetupCodeLinkError: Error, Equatable, Sendable {
    /// A counter-based code (HOTP). Apassy makes time-based codes only.
    case counterBased
    case invalid

    public var message: String {
        switch self {
        case .counterBased: "This link is for a counter-based code. Apassy supports time-based codes only."
        case .invalid: "This setup link is not valid. Copy the setup key from the website instead."
        }
    }
}

/// An `otpauth://totp` link that another app or a website opened in Apassy.
///
/// The link holds the seed of the code. Only the names are readable, and no description or dump of
/// this value shows the seed. The rules are those of `Totp::parse` in `src/otp.rs`, so the core does
/// not refuse a link that this type accepted.
public struct SetupCodeLink: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    static let scheme = "otpauth"
    private static let maxBytes = 2048
    private static let maxNameBytes = 100
    private static let minKeyBytes = 10

    /// The service that the link names, or an empty text. Any website can write any name here.
    public let issuer: String
    public let account: String
    let uri: String

    public init(_ url: URL) throws(SetupCodeLinkError) {
        try self.init(url.absoluteString)
    }

    init(_ text: String) throws(SetupCodeLinkError) {
        let prefix = Self.scheme + "://"
        guard text.utf8.count <= Self.maxBytes, text.lowercased().hasPrefix(prefix) else { throw .invalid }
        let rest = text.dropFirst(prefix.count)
        // Some services omit the label and put the query after the type.
        guard let end = rest.firstIndex(where: { $0 == "/" || $0 == "?" }) else { throw .invalid }
        switch rest[..<end].lowercased() {
        case "totp": break
        case "hotp": throw .counterBased
        default: throw .invalid
        }
        let parts = rest[end...].split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let query = parts.count == 2 ? parts[1].prefix { $0 != "#" } : ""
        let issuer = try Self.issuer(checking: query)

        let label = Self.decode(parts[0].drop { $0 == "/" }) ?? ""
        let names = label.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        account = Self.clean(names.last ?? "")
        self.issuer = issuer.isEmpty && names.count == 2 ? Self.clean(names[0]) : issuer
        uri = text
    }

    /// The name for a new credential, and the title of the sheet.
    public var name: String {
        if !issuer.isEmpty { return issuer }
        return account.isEmpty ? "One-time password" : account
    }

    public var description: String { "SetupCodeLink" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    /// Checks the settings of the code and returns the `issuer` parameter.
    private static func issuer(checking query: Substring) throws(SetupCodeLinkError) -> String {
        var issuer = ""
        var seen = Set<String>()
        for pair in query.split(separator: "&") {
            let sides = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let name = sides[0].lowercased()
            let raw = sides.count == 2 ? sides[1] : ""
            if name == "issuer" {
                let value = clean(decode(Substring(raw.replacing("+", with: " "))) ?? "")
                if !value.isEmpty { issuer = value }
                continue
            }
            guard ["secret", "algorithm", "digits", "period"].contains(name) else { continue }
            // The core reads a plus sign as a space, and it knows no letters outside ASCII here.
            guard seen.insert(name).inserted, let value = decode(Substring(raw.replacing("+", with: " "))),
                  value.utf8.allSatisfy({ $0 < 128 }) else { throw .invalid }
            let valid = switch name {
            case "secret": isKey(value)
            case "algorithm": ["SHA1", "SHA256", "SHA512"].contains(value.uppercased())
            case "digits": Int(value).map((6...8).contains) == true
            default: Int(value).map((15...120).contains) == true
            }
            guard valid else { throw .invalid }
        }
        guard seen.contains("secret") else { throw .invalid }
        return issuer
    }

    private static func decode(_ text: Substring) -> String? { String(text).removingPercentEncoding }

    /// Whether the text is Base32 of at least 80 bits, in groups that whole bytes can make.
    private static func isKey(_ text: String) -> Bool {
        var symbols = text[...]
        while symbols.last == "=" { symbols.removeLast() }
        var count = 0
        for byte in symbols.utf8 {
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "2")...UInt8(ascii: "7"):
                count += 1
            case UInt8(ascii: " "), UInt8(ascii: "-"): continue
            default: return false
            }
        }
        return ![1, 3, 6].contains(count % 8) && count * 5 / 8 >= minKeyBytes
    }

    /// A name for the screen: one line, no invisible characters that can reorder it, and short enough
    /// for the title of a credential.
    private static func clean(_ text: String) -> String {
        var name = ""
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: continue
            default: break
            }
            guard name.utf8.count + String(scalar).utf8.count <= maxNameBytes else { break }
            name.unicodeScalars.append(scalar)
        }
        return name.trimmingCharacters(in: .whitespaces)
    }
}
