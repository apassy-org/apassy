import ApassyCompanionKit
import Foundation

/// The Connect code that the iPhone scans on the Mac and hands to the watch (ADR 0032, ADR 0039
/// section 6): a device link of the relay (`apassy_lnk_<team>_<hex>`) with a handoff
/// (`&handoff=`). A plain device link cannot connect a watch.
public enum WatchConnectLink {
    /// The longest name of the watch before the link marker, in UTF-8 bytes (ADR 0039 section 2).
    public static let maxNameBytes = 17
    /// The name when the watch has no usable name of its own.
    public static let fallbackName = "Apple Watch"

    /// Whether `text` is a Connect code that can connect a watch: a device link with a handoff
    /// (`ApassyCode`, the classifier of every scanned code).
    public static func isConnectLink(_ text: String) -> Bool {
        guard case .deviceLink(let link) = ApassyCode.classify(text) else { return false }
        return link.hasHandoff && link.team != nil
    }

    /// The questions team of a device link (`t_` and ten base32 letters), or nil.
    public static func team(of text: String) -> String? {
        ApassyCode.linkTeam(text)
    }

    /// Why `code` cannot connect a watch, or nil when it can (the device link of the Mac's
    /// "Add a Device…", with its handoff).
    public static func problem(_ code: ApassyCode) -> String? {
        switch code {
        case .deviceLink(let link) where link.team == nil:
            return "This code does not work. \(ApassyCode.macPlace)"
        case .deviceLink(let link) where !link.hasHandoff:
            return "This code only syncs a vault. Update Apassy on your Mac, then scan a new code of Settings › Devices › Add a Device…"
        case .deviceLink:
            return nil
        case .nodePairing:
            return "This code sets up a node, not an Apple Watch. \(ApassyCode.macPlace)"
        case .wifiPairing, .connect:
            return "This code can't add an Apple Watch. \(ApassyCode.macPlace)"
        case .unusable, .notApassy:
            return code.problem
        }
    }

    /// The name that the watch sends with the link: the name of the device as the Mac accepts it
    /// (`TextRules.deviceName`), cut to 17 UTF-8 bytes at a character boundary, else "Apple Watch".
    public static func defaultName(deviceName: String) -> String {
        let cleaned = TextRules.deviceName(from: deviceName, fallback: "")
        var name = ""
        for character in cleaned {
            guard name.utf8.count + String(character).utf8.count <= maxNameBytes else { break }
            name.append(character)
        }
        let trimmed = TextRules.trimmed(name)
        return trimmed.isEmpty ? fallbackName : trimmed
    }
}
