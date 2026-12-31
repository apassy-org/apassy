import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The route words of the device rows in Settings > Devices (`docs/design/devices-settings-mockup.html`,
/// plan S2–S3 unit N6): "via your Mac" for a node on the tailnet, "via Apassy relay", "Wi-Fi", and
/// the quiet Tailscale line. Synthetic values only.
@Suite("Device routes")
struct DeviceRouteTests {
    static let pin = "u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE"
    static let origin = "https://100.64.0.7:8444"

    static func entry(id: String = "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", relay: String?, pin: String? = nil,
        name: String? = nil, source: String? = nil) -> VaultEntry
    {
        VaultEntry(
            id: id, name: "Personal", relayURL: relay, teamID: relay == nil ? nil : "t_7k2m5q4x3c",
            deviceID: relay == nil ? nil : 3, addedAt: 1, syncSource: source, pin: pin, nodeName: name)
    }

    @Test("the four words of the mockup")
    func words() {
        #expect(DeviceRoute.viaYourMac(name: nil).text == "via your Mac")
        #expect(DeviceRoute.viaYourMac(name: "Mac mini").text == "via your Mac")
        #expect(DeviceRoute.viaServer(hosted: true).text == "via Apassy Connect")
        #expect(DeviceRoute.viaServer(hosted: false).text == "via your own server")
        #expect(DeviceRoute.wifi.text == "Wi-Fi")
        #expect(DeviceRoute.viaYourMac(name: "Mac mini").detail == "Through Tailscale to Mac mini.")
        #expect(DeviceRoute.viaYourMac(name: nil).detail == "Through Tailscale to your Mac.")
        #expect(DeviceRoute.viaServer(hosted: true).detail == nil)
    }

    @Test("the sync route of a vault: a pinned relay is via your Mac, a hosted one via Apassy Connect, another via your own server, none else")
    func vaultRoutes() {
        #expect(DeviceRoute.of(Self.entry(relay: Self.origin, pin: Self.pin, name: "Mac mini")) == .viaYourMac(name: "Mac mini"))
        #expect(DeviceRoute.of(Self.entry(relay: Self.origin, pin: Self.pin)) == .viaYourMac(name: nil))
        #expect(DeviceRoute.of(Self.entry(relay: "https://apassy-relay.wyderka.cc")) == .viaServer(hosted: true))
        #expect(DeviceRoute.of(Self.entry(relay: "https://relay.example.test")) == .viaServer(hosted: false))
        #expect(DeviceRoute.of(Self.entry(relay: nil)) == nil)
        #expect(DeviceRoute.of(Self.entry(relay: nil, source: "icloud")) == nil)
        // No route word names the Apassy relay as a product.
        for route in [DeviceRoute.viaServer(hosted: true), .viaServer(hosted: false), .viaYourMac(name: nil), .wifi] {
            #expect(!route.text.contains("Apassy relay"))
        }
        // A pinned node is never the hosted relay: no free-relay notice for it.
        #expect(FreeRelayNotice.relaySyncLine(for: Self.entry(relay: Self.origin, pin: Self.pin)) == nil)
    }

    @Test("the Devices footer names the Mac on Wi-Fi only while one is paired, and never the Apassy relay")
    func footer() {
        #expect(!DevicesFooter.text(wifiPaired: false).contains("Wi-Fi"))
        #expect(DevicesFooter.text(wifiPaired: true).hasSuffix("Runs of the Mac on Wi-Fi show on the same network."))
        for paired in [false, true] {
            #expect(!DevicesFooter.text(wifiPaired: paired).contains("Apassy relay"))
            #expect(DevicesFooter.text(wifiPaired: paired).contains("Via your Mac, use Tailscale or Apassy Connect."))
        }
    }

    @Test("the node words line shows the words of the core, and nothing for a hosted team")
    func nodeWordsLine() {
        let words = "noodle monkey dinner sled guitar garden"
        #expect(DeviceRoute.nodeWordsLine(NodeInfo(origin: Self.origin, nodeWords: words)) == "Node words to compare: \(words)")
        #expect(DeviceRoute.nodeWordsLine(NodeInfo(origin: Self.origin)) == nil)
        #expect(DeviceRoute.nodeWordsLine(nil) == nil)
    }

    @Test("the route of a questions team takes the node's name from the entry of its origin")
    func questionRoutes() {
        let entries = [
            Self.entry(id: "a", relay: "https://apassy-relay.wyderka.cc"),
            Self.entry(id: "b", relay: Self.origin, pin: Self.pin, name: "Mac mini"),
        ]
        let node = QuestionsStatus(enabled: true, node: NodeInfo(origin: Self.origin))
        #expect(DeviceRoute.of(node, entries: entries) == .viaYourMac(name: "Mac mini"))
        #expect(DeviceRoute.of(node, entries: []) == .viaYourMac(name: nil))
        let other = QuestionsStatus(enabled: true, node: NodeInfo(origin: "https://100.64.0.9:8444"))
        #expect(DeviceRoute.of(other, entries: entries) == .viaYourMac(name: nil))
        #expect(DeviceRoute.of(QuestionsStatus(enabled: true), entries: entries) == .viaServer(hosted: true))
        // A team without a node takes the server of its own vault when that vault syncs through one.
        let own = [Self.entry(id: "d", relay: "https://relay.example.test")]
        #expect(DeviceRoute.of(QuestionsStatus(enabled: true), vaultID: "d", entries: own) == .viaServer(hosted: false))
        #expect(DeviceRoute.of(QuestionsStatus(enabled: true), vaultID: "a", entries: entries) == .viaServer(hosted: true))
        // An entry without a pin never names a node, even with the same origin.
        let unpinned = [Self.entry(id: "c", relay: Self.origin, name: "Not a node")]
        #expect(DeviceRoute.of(node, entries: unpinned) == .viaYourMac(name: nil))
    }

    @Test("the Tailscale line names each node once")
    func tailscaleLine() {
        func node(_ id: String, _ name: String?) -> UnreachableNode {
            UnreachableNode(id: id, vaultName: id, nodeName: name)
        }
        #expect(DeviceRoute.tailscaleOffLine([]) == nil)
        #expect(DeviceRoute.tailscaleOffLine([node("a", nil)]) == "Turn on Tailscale on this iPhone to reach your Mac.")
        #expect(DeviceRoute.tailscaleOffLine([node("a", "Mac mini")]) == "Turn on Tailscale on this iPhone to reach Mac mini.")
        #expect(
            DeviceRoute.tailscaleOffLine([node("a", "Mac mini"), node("b", "Mac mini")])
                == "Turn on Tailscale on this iPhone to reach Mac mini.")
        #expect(
            DeviceRoute.tailscaleOffLine([node("a", "Mac mini"), node("b", nil)])
                == "Turn on Tailscale on this iPhone to reach Mac mini.")
        #expect(
            DeviceRoute.tailscaleOffLine([node("a", "Mac mini"), node("b", "MacBook Pro")])
                == "Turn on Tailscale on this iPhone to reach Mac mini and MacBook Pro.")
        #expect(
            DeviceRoute.tailscaleOffLine([node("a", "Mac mini"), node("b", "MacBook Pro"), node("c", "iMac")])
                == "Turn on Tailscale on this iPhone to reach Mac mini, MacBook Pro, and iMac.")
    }

    @Test("the line takes the reason of the dial; with several Macs it does not say which one is offline")
    func unreachableLine() {
        func node(_ id: String, _ name: String?) -> UnreachableNode {
            UnreachableNode(id: id, vaultName: id, nodeName: name)
        }
        func dial(_ state: ConnectDialState) -> ConnectStatus { ConnectStatus(state: .account, dialState: state) }
        let two = [node("a", "Mac mini"), node("b", "MacBook Pro")]
        #expect(DeviceRoute.unreachableLine([], connect: dial(.macOffline)) == nil)
        #expect(DeviceRoute.unreachableLine(two, connect: nil) == DeviceRoute.tailscaleOffLine(two))
        #expect(DeviceRoute.unreachableLine(two, connect: dial(.unused)) == DeviceRoute.tailscaleOffLine(two))
        #expect(
            DeviceRoute.unreachableLine([node("a", nil)], connect: dial(.macOffline))
                == "Your Mac is offline. Open Apassy there and unlock the vault.")
        #expect(
            DeviceRoute.unreachableLine(two, connect: dial(.macOffline))
                == "One of your Macs is offline. Open Apassy there and unlock the vault.")
        #expect(
            DeviceRoute.unreachableLine(two, connect: dial(.notOnConnect))
                == "Apassy Connect does not reach Mac mini and MacBook Pro now. Turn on Tailscale.")
    }

    @Test("a vault of the Apassy Connect account names no relay and no Tailscale")
    func managedTexts() {
        let nodes = [UnreachableNode(id: "a", vaultName: "a", nodeName: "Mac mini")]
        var texts = ConnectDialState.allTested.compactMap {
            DeviceRoute.unreachableLine(nodes, connect: ConnectStatus(state: .account, dialState: $0), managed: true)
        }
        #expect(texts.count == ConnectDialState.allTested.count)
        #expect(
            DeviceRoute.unreachableLine(nodes, connect: nil, managed: true)
                == "Mac mini does not answer. Open Apassy there.")
        let copy = SyncCopyText(managed: true)
        texts += [copy.title, copy.use, copy.stale, copy.forked, copy.place, ConnectDevicesText.footer]
        texts += [DevicesFooter.text(wifiPaired: true, managed: true), Decisions.wifiOnlyLine(vault: "Personal", managed: true)]
        for error in ["relay_unreachable", "feed_unavailable", "feed_rate"] {
            let vault = FeedVault(vaultID: "v", vaultName: "Personal", teamID: "t", error: error, relayEnded: false, macs: [])
            texts += [AgentsText.vaultProblem(vault, managed: true) ?? "relay"]
        }
        for text in texts {
            #expect(!text.localizedCaseInsensitiveContains("relay"), "\(text)")
            #expect(!text.contains("Tailscale"), "\(text)")
        }
        // The self-hosted texts stay.
        #expect(SyncCopyText(managed: false).use == "Use the relay copy")
    }
}

private extension ConnectDialState {
    static let allTested: [ConnectDialState] = [
        .unused, .connected, .macOffline, .notOnConnect, .limit, .unreachable, .refused, .unknown,
    ]
}
