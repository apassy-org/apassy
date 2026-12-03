// One way in for every code that the iPhone scans or pastes (review IOS-01, IOS-09).
//
// The four kinds of code that a Mac or a node shows, as the Mac writes them:
//
//     apassy://pair?v=1&h=…&p=…&c=…&s=…&n=…&e=…                       Wi-Fi companion (src/companion/link.rs)
//     https://<relay>/link#apassy_lnk_<team>_<hex>[&pin=…][&handoff=…]  relay device link (src/sync/relay/link.rs)
//     apassy_alk_acc_<10 base32>_<64 hex>_<64 hex>                    Apassy Connect (src/connect/words.rs)
//     https://<node>/pair#apassy_tcd_<64 hex>&pin=…                     node pairing (src/sync/relay/link.rs)
//
// Every scanner of the app asks `ApassyCode.classify` first and sends the code to the flow of its
// kind, so no scanner answers a real Apassy code with "not an Apassy code". The checks here are
// of the form only; the flow of each kind checks the whole code (the core, or `PairingLink`).

import Foundation

/// What a scanned or pasted text is.
public enum ApassyCode: Equatable, Sendable {
    /// The Wi-Fi companion link (contract companion-v1 5.1), parsed and not expired.
    case wifiPairing(PairingLink)
    /// A device link of a relay or a node (contract node-pairing-v1 section 5): it adds this
    /// iPhone to the questions team, or the vault, of a Mac.
    case deviceLink(DeviceLink)
    /// The code of Apassy Connect (connect-account-v1 section 2): this iPhone joins the account.
    case connect(String)
    /// A node pairing code: a Mac makes a team on a node with it. An iPhone never uses one.
    case nodePairing
    /// An Apassy code that cannot be used (expired, another version, cut). The text says why.
    case unusable(String)
    /// Text that is not an Apassy code.
    case notApassy

    /// A device link, as it was scanned (without white space at its ends).
    public struct DeviceLink: Equatable, Sendable {
        public let text: String

        public init(_ text: String) {
            self.text = text
        }

        /// The questions team of the link (`t_` and ten base32 letters), or nil.
        public var team: String? { ApassyCode.linkTeam(text) }

        /// Whether the link carries the ADR 0032 handoff (`&handoff=`): an Apple Watch needs it.
        public var hasHandoff: Bool { text.contains("&handoff=") }
    }

    // MARK: Texts

    /// Where the Mac makes the code of each kind today (`ADD_DEVICE` of the Mac's Settings ›
    /// Devices).
    public static let macPlace = "On your Mac, open Apassy › Settings › Devices › Add a Device…"

    /// The one line for text that is not an Apassy code.
    public static let notApassyText = "This is not an Apassy code. \(macPlace)"

    /// A node pairing code is for a Mac; an iPhone joins with the Mac's device link.
    public static let nodePairingText =
        "This code connects a Mac to a node. On your Mac, add this iPhone with “Add a Device…”, then scan that code."

    /// The core's reason for a text with the prefix of a Connect code that is not one
    /// (`link_invalid` of `ios/ApassyCore/src/core/connect.rs`; a model test pins it to that file).
    public static let connectInvalidText =
        "This code does not work: it was used, it expired, or it is not valid. On your Mac, open Apassy > Settings > Connect and make a new code with “Add a device…”."

    /// The text of a code that a scanner cannot use, or nil for a code that it takes.
    public var problem: String? {
        switch self {
        case .wifiPairing, .deviceLink, .connect: nil
        case .nodePairing: Self.nodePairingText
        case .unusable(let reason): reason
        case .notApassy: Self.notApassyText
        }
    }

    // MARK: Classify

    /// The prefix of a Connect code.
    public static let connectPrefix = "apassy_alk_"

    /// What `text` is. `now` is the clock of the expiry of a Wi-Fi link.
    public static func classify(_ text: String, now: Date = Date()) -> ApassyCode {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .notApassy }
        // The Wi-Fi companion: the only kind with the `apassy:` scheme. A code of that scheme never
        // goes to another flow, even when it contains a relay token.
        if trimmed.lowercased().hasPrefix("apassy:") {
            do {
                return .wifiPairing(try PairingLink.parse(trimmed, now: now))
            } catch PairingLinkError.notAPairingLink {
                return .notApassy
            } catch {
                return .unusable(error.localizedDescription)
            }
        }
        if trimmed.contains("#apassy_tcd_") || trimmed.hasPrefix("apassy_tcd_") { return .nodePairing }
        if trimmed.hasPrefix(connectPrefix) {
            // The prefix of a Connect code without its form (an old code without the key
            // fingerprint, or a cut one): the core's reason, and nothing is sent.
            return connectCode(trimmed).map(ApassyCode.connect) ?? .unusable(connectInvalidText)
        }
        // The token alone, or in the fragment of a link (`<origin>/link#apassy_lnk_…`). The core
        // checks the origin and the path.
        if !trimmed.contains(where: \.isNewline),
            trimmed.hasPrefix("apassy_lnk_") || trimmed.contains("#apassy_lnk_")
        {
            return .deviceLink(DeviceLink(trimmed))
        }
        return .notApassy
    }

    /// Whether `text` has the Connect code form, `apassy_alk_<account id>_<64 hex>_<64 hex>`:
    /// the account id, the secret, and the full key digest. Historical 32-hex fingerprints are
    /// recognized too; recognition does not authorize a join. The core checks the code and its
    /// protocol version. Returns the trimmed code, or nil.
    public static func connectCode(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(connectPrefix) else { return nil }
        let rest = trimmed.dropFirst(connectPrefix.count)
        let base32 = Set("abcdefghijklmnopqrstuvwxyz234567")
        let hex = Set("0123456789abcdef")
        let account = rest.prefix(14)
        guard account.count == 14, account.hasPrefix("acc_"), account.dropFirst(4).allSatisfy(base32.contains),
            rest.dropFirst(14).first == "_"
        else { return nil }
        let tail = rest.dropFirst(15)
        guard tail.count == 64 + 1 + 64 || tail.count == 64 + 1 + 32 else { return nil }
        let secret = tail.prefix(64)
        let fingerprint = tail.dropFirst(65)
        guard secret.allSatisfy(hex.contains), tail.dropFirst(64).first == "_", fingerprint.allSatisfy(hex.contains)
        else { return nil }
        return trimmed
    }

    /// The team of a device link, `apassy_lnk_<team id>_<hex>` (a team id is `t_` and 10 of a-z
    /// and 2-7), alone or after `/link#`, or nil.
    public static func linkTeam(_ text: String) -> String? {
        guard let start = text.range(of: "apassy_lnk_") else { return nil }
        let code = text[start.upperBound...].prefix { $0 != "&" && !$0.isWhitespace }
        let team = code.prefix(12)
        let base32 = Set("abcdefghijklmnopqrstuvwxyz234567")
        let hex = Set("0123456789abcdef")
        guard team.count == 12, team.hasPrefix("t_"), team.dropFirst(2).allSatisfy(base32.contains),
            code.dropFirst(12).first == "_", code.count > 13, code.dropFirst(13).allSatisfy(hex.contains)
        else { return nil }
        return String(team)
    }
}
