import Foundation
import Testing

@testable import ApassyCompanionKit

/// The one classifier of every scanned or pasted code (review IOS-01, IOS-09). The samples are the
/// synthetic vectors of the Mac's own tests: `src/companion/link.rs` and
/// `src/desktop/ui/companion_tests.rs` (Wi-Fi), `src/sync/relay/link.rs` (device links and the node
/// pairing link), and `src/connect/words.rs` (Connect). None is a real pairing capability.
@Suite("Apassy code")
struct ApassyCodeTests {
    static let now = Date(timeIntervalSince1970: 1_790_000_000)

    // src/desktop/ui/companion_tests.rs
    static let wifi =
        "apassy://pair?v=1&h=Mac-mini.local,192.0.2.10&p=48620&c=5PYNCqbX89O2pklLHIYbmfZJxvnsUauvIBsg8pcyfJU&s=s9IIzFKuwMPGM-IW92PJK8U5dG0y14hgHYP9lX4UI0g&n=Mac%20mini&e=1790000300"

    // src/sync/relay/link.rs
    static let linkCode =
        "apassy_lnk_t_7k2m5q4x3c_abababababababababababababababababababababababababababababababab"
    static let handoff =
        "2.oKGio6SlpqeoqaqrrK2urw.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8.BAIX5hfwtkQ5KCePlpmeaaI6TywVK99tbN9m5bgCgtTtGUp968uXcS0t2jyoWqh2Wlb0X8dYWZZS8ol8ZTBuV5Q"
    static let fullLink =
        "https://100.64.0.7:8444/link#\(linkCode)&pin=u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE&alt=apassy-mini.tail0123.ts.net,[fd7a:115c:a1e0::7]:8444&name=Mac%20mini%20%E2%80%9CStudio%E2%80%9D&handoff=\(handoff)"
    static let fullWithoutHandoff =
        "https://100.64.0.7:8444/link#\(linkCode)&pin=u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE&alt=apassy-mini.tail0123.ts.net,[fd7a:115c:a1e0::7]:8444&name=Mac%20mini%20%E2%80%9CStudio%E2%80%9D"
    static let hostedLink = "https://apassy-relay.wyderka.cc/link#\(linkCode)&handoff=\(handoff)"
    static let pairLink =
        "https://100.64.0.7:8444/pair#apassy_tcd_cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd&pin=u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE&alt=apassy-mini.tail0123.ts.net,[fd7a:115c:a1e0::7]:8444&name=build-box"

    // src/connect/words.rs
    static let connect =
        "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))_\(String(repeating: "ab", count: 32))"
    static let legacyConnect =
        "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))_\(String(repeating: "ab", count: 16))"

    @Test("the Mac's Wi-Fi companion link is a Wi-Fi pairing, with its Mac")
    func wifi() {
        guard case .wifiPairing(let link) = ApassyCode.classify("  \(Self.wifi)\n", now: Self.now) else {
            Issue.record("not a Wi-Fi pairing")
            return
        }
        #expect(link.macName == "Mac mini")
        #expect(link.hosts == ["Mac-mini.local", "192.0.2.10"])
        #expect(ApassyCode.classify(Self.wifi, now: Self.now).problem == nil)
    }

    @Test("each device link of the Mac is a device link: hosted, pinned, with and without the handoff, and bare")
    func deviceLinks() {
        for (text, handoff) in [
            (Self.fullLink, true), (Self.fullWithoutHandoff, false), (Self.hostedLink, true), (Self.linkCode, false),
        ] {
            guard case .deviceLink(let link) = ApassyCode.classify(" \(text) \n", now: Self.now) else {
                Issue.record("not a device link: \(text)")
                continue
            }
            #expect(link.text == text)
            #expect(link.team == "t_7k2m5q4x3c")
            #expect(link.hasHandoff == handoff)
            #expect(ApassyCode.classify(text).problem == nil)
        }
    }

    @Test("the token in the fragment of any path is a device link: the core checks the origin and the path")
    func tokenInFragment() {
        let link = "https://relay.example.test/join#\(Self.linkCode)&handoff=\(Self.handoff)"
        #expect(ApassyCode.classify(link) == .deviceLink(.init(link)))
        // A token in a query, or after a second line, is no link of the Mac.
        #expect(ApassyCode.classify("https://example.test/?code=\(Self.linkCode)") == .notApassy)
        #expect(ApassyCode.classify("note\n\(Self.fullLink)") == .notApassy)
    }

    @Test("full-digest and historical Connect codes reach the core for verification")
    func connect() {
        for code in [Self.connect, Self.legacyConnect] {
            #expect(ApassyCode.classify(" \(code)\n") == .connect(code))
            #expect(ApassyCode.connectCode(" \(code)\n") == code)
            #expect(ApassyCode.classify(code).problem == nil)
        }
    }

    @Test("Connect rejects malformed digest lengths", arguments: [0, 31, 33, 63, 65, 96])
    func malformedConnectDigestLength(length: Int) {
        let code = "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))_\(String(repeating: "a", count: length))"
        #expect(ApassyCode.connectCode(code) == nil)
        #expect(ApassyCode.classify(code) == .unusable(ApassyCode.connectInvalidText))
    }

    @Test("Connect digests must remain lowercase hex", arguments: [32, 64])
    func malformedConnectDigest(length: Int) {
        for suffix in ["g", "A", "_", "é"] {
            let code = "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))_\(String(repeating: "a", count: length - 1))\(suffix)"
            #expect(ApassyCode.connectCode(code) == nil)
            #expect(ApassyCode.classify(code) == .unusable(ApassyCode.connectInvalidText))
        }
    }

    @Test("a node pairing code keeps its own note, bare or as a link")
    func nodePairing() {
        let bare = "apassy_tcd_\(String(repeating: "cd", count: 32))"
        for text in [Self.pairLink, bare] {
            #expect(ApassyCode.classify(text) == .nodePairing)
            #expect(ApassyCode.classify(text).problem == ApassyCode.nodePairingText)
        }
    }

    @Test("an Apassy code that cannot be used says why, never that it is not an Apassy code")
    func unusable() {
        let expired = ApassyCode.classify(Self.wifi, now: Date(timeIntervalSince1970: 1_790_000_300))
        #expect(expired == .unusable(PairingLinkError.expired.errorDescription!))
        let version = ApassyCode.classify(Self.wifi.replacingOccurrences(of: "v=1", with: "v=2"), now: Self.now)
        #expect(version == .unusable(PairingLinkError.unsupportedVersion("2").errorDescription!))
        let cut = ApassyCode.classify(Self.wifi.replacingOccurrences(of: "p=48620", with: "p=0"), now: Self.now)
        #expect(cut == .unusable(PairingLinkError.badParameter("p").errorDescription!))
        for text in [String(Self.connect.dropLast(2)), "apassy_alk_", "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))"] {
            #expect(ApassyCode.classify(text) == .unusable(ApassyCode.connectInvalidText), "\(text)")
        }
        for code in [expired, version, cut, ApassyCode.classify("apassy_alk_"), ApassyCode.classify(Self.pairLink)] {
            #expect(code.problem != ApassyCode.notApassyText)
        }
    }

    @Test("a Wi-Fi code never goes to the relay, even with a relay token in it")
    func wifiSchemeStays() {
        for text in ["apassy://pair?v=1&n=/link#apassy_lnk_abc", "APASSY://pair/wrong/link#\(Self.linkCode)"] {
            guard case .deviceLink = ApassyCode.classify(text, now: Self.now) else { continue }
            Issue.record("a code of the apassy: scheme went to the relay: \(text)")
        }
    }

    @Test("text that is not an Apassy code gets the one plain line", arguments: [
        "",
        "   ",
        "hello",
        "https://example.test/not-apassy",
        "https://apassy.app",
        "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP",
        "apassy://other?v=1",
        "apassy_lnk_ab\ncd",
    ])
    func notApassy(text: String) {
        #expect(ApassyCode.classify(text, now: Self.now) == .notApassy)
        #expect(ApassyCode.classify(text, now: Self.now).problem == ApassyCode.notApassyText)
    }

    @Test("the plain line names the Mac's Add a Device…")
    func rejectionText() {
        #expect(
            ApassyCode.notApassyText
                == "This is not an Apassy code. On your Mac, open Apassy › Settings › Devices › Add a Device…")
        #expect(PairingLinkError.notAPairingLink.errorDescription == ApassyCode.notApassyText)
    }

    @Test("no text names a Mac place that is gone, or the Apassy relay")
    func noOldPlaces() {
        let errors: [PairingLinkError] = [
            .notAPairingLink, .unsupportedVersion("2"), .missingParameter("h"), .badParameter("p"), .tooManyHosts,
            .badPinOrSecret, .expired,
        ]
        let texts =
            errors.compactMap(\.errorDescription) + [
                ApassyCode.notApassyText, ApassyCode.nodePairingText, CompanionError.linkExpired.errorDescription ?? "",
            ]
        for text in texts {
            for gone in ["Pair an iPhone", "iPhone companion", "Pair…", "Apassy relay", "Add an iPhone or a Mac"] {
                #expect(!text.contains(gone), "\(gone) in “\(text)”")
            }
        }
    }
}
