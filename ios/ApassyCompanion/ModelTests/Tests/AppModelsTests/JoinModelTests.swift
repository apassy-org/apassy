import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Synchronization
import Testing

@testable import AppModels

@MainActor
@Suite("JoinModel")
struct JoinModelTests {
    private let link = "https://apassy-relay.example/link#apassy_lnk_abc123"

    @MainActor
    final class Fixture {
        let service = PreviewVaultService(empty: true)
        let store = MemoryPassphraseStore()
        let settings = makeSettings()
        var finished: [VaultEntry] = []
        var cancelled = 0
        var companionCodes: [String] = []
        var companionProblem: String?
        /// Whether the app is in the background, as the vault model says.
        var away = false
        var model: JoinModel!

        init(
            biometry: Biometry = .faceID, deviceName: String = "Test iPhone",
            purpose: JoinModel.Purpose = .vault,
            answerKey: (@Sendable (_ team: String?) throws -> Data)? = nil
        ) {
            model = JoinModel(
                service: service, passphraseStore: store, settings: settings, biometry: biometry,
                deviceName: deviceName, purpose: purpose, pollInterval: .milliseconds(20),
                isAway: { [unowned self] in away }, answerKey: answerKey,
                onFinished: { [unowned self] vault in finished.append(vault) },
                onCancel: { [unowned self] in cancelled += 1 },
                onCompanionCode: { [unowned self] code in
                    companionCodes.append(code)
                    return companionProblem
                })
        }

        /// Scan the link, send it, and wait for the passphrase screen.
        func toPassphrase(link: String) async -> Bool {
            model.handleCode(link)
            await model.start()
            return await waitUntil { model.step == .passphrase(team: "Personal") }
        }
    }

    @Test("text that is not an Apassy code only sets the one plain line")
    func notALink() {
        let fixture = Fixture()
        fixture.model.showScanner()
        fixture.model.handleCode("https://example.com")
        #expect(fixture.model.scanNote == ApassyCode.notApassyText)
        #expect(fixture.model.step == .scan)
    }

    @Test("the scanner takes each kind of the Mac's codes, and never calls one of them not an Apassy code")
    func everyKindOfCode() {
        let device = "https://100.64.0.7:8444/link#apassy_lnk_t_7k2m5q4x3c_\(String(repeating: "ab", count: 32))&pin=\(Self.pin)"
        let connect = "apassy_alk_acc_k7m2q4x3ca_\(String(repeating: "cd", count: 32))_\(String(repeating: "ab", count: 16))"
        let node = "https://100.64.0.7:8444/pair#apassy_tcd_\(String(repeating: "cd", count: 32))&pin=\(Self.pin)"
        for (code, step) in [(device, JoinModel.Step.name(link: device)), (connect, .name(link: connect))] {
            let fixture = Fixture(purpose: .approvals)
            fixture.model.showScanner()
            fixture.model.handleCode(" \(code)\n")
            #expect(fixture.model.step == step)
            #expect(fixture.model.scanNote == nil)
        }
        let wifi = Fixture()
        wifi.model.showScanner()
        wifi.model.handleCode(pairingLinkText(expiresIn: 300))
        #expect(wifi.companionCodes.count == 1)
        let pairing = Fixture()
        pairing.model.showScanner()
        pairing.model.handleCode(node)
        #expect(pairing.model.scanNote == JoinModel.nodePairingNote)
        for note in [wifi.model.scanNote, pairing.model.scanNote] {
            #expect(note != ApassyCode.notApassyText)
        }
    }

    @Test("a device link goes to the name step")
    func linkToNameStep() {
        let fixture = Fixture()
        fixture.model.handleCode("https://example.com")
        fixture.model.handleCode("  \(link) \n")
        #expect(fixture.model.step == .name(link: link))
        #expect(fixture.model.scanNote == nil)
        #expect(fixture.companionCodes.isEmpty)
    }

    @Test("a join for approvals takes the device link of the Mac and adds the vault the same way")
    func approvalsJoin() async {
        let fixture = Fixture(purpose: .approvals)
        #expect(fixture.model.purpose == .approvals)
        #expect(await fixture.toPassphrase(link: link))
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        fixture.model.notNow()
        fixture.model.complete()
        #expect(fixture.finished.count == 1)
    }

    @Test("the approvals instructions name the place of the Mac today, not the Wi-Fi Pair…")
    func approvalsInstructions() {
        #expect(JoinModel.approvalsInstructions.contains("Settings › Devices › Add Device…"))
        #expect(!JoinModel.approvalsInstructions.contains("Add an iPhone or a Mac"))
        #expect(!JoinModel.approvalsInstructions.contains("Pair…"))
        #expect(JoinModel.approvalsICloudNote.contains("Connect this iPhone"))
    }

    @Test("after a join the model reads whether requests are on, and never takes it from the join")
    func requestsAfterTheJoin() async {
        for (enabled, registered, expected) in [
            (true, true, JoinModel.Requests.on), (true, false, .waiting), (false, true, .off),
        ] {
            let fixture = Fixture(biometry: .none, purpose: .approvals)
            await fixture.service.setQuestions(enabled: enabled, registered: registered)
            #expect(await fixture.toPassphrase(link: link))
            #expect(fixture.model.requests == .checking)
            await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
            #expect(await waitUntil { fixture.model.requests != .checking })
            #expect(fixture.model.requests == expected)
        }
    }

    @Test("requests of a vault that closed while the app was away are not known")
    func requestsNotKnown() async {
        let fixture = Fixture(biometry: .none)
        #expect(await fixture.toPassphrase(link: link))
        fixture.away = true
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        #expect(await waitUntil { fixture.model.requests != .checking })
        #expect(fixture.model.requests == .unknown)
    }

    @Test("the state of requests is that of the joined vault, and an error or a removal is not on")
    func requestsOfTheVault() {
        let on = QuestionsStatus(enabled: true, hasKey: true, registered: true)
        func requests(_ status: QuestionsStatus, error: String? = nil) -> JoinModel.Requests {
            let vault = QuestionsVault(vaultID: "new", vaultName: "New", status: status, error: error)
            return .init(QuestionsList(status: .off, questions: [], vaults: [vault]), vaultID: "new")
        }
        #expect(requests(on) == .on)
        #expect(requests(on, error: "relay_unreachable") == .unknown)
        var status = on
        status.hasKey = false
        #expect(requests(status) == .waiting)
        status = on
        status.removed = true
        #expect(requests(status) == .off)
        status = on
        status.relayEnded = true
        #expect(requests(status) == .unknown)
    }

    @Test("each word check names the Mac and says what to do when a word differs")
    func wordChecks() {
        let fixture = Fixture(deviceName: "Test iPhone")
        #expect(JoinModel.wordsTitle(["amber", "marble"]) == "Check the two words")
        #expect(JoinModel.wordsTitle(Array(repeating: "amber", count: 6)) == "Check the six words")
        #expect(fixture.model.wordsPlace.contains("Your Mac") && fixture.model.wordsPlace.contains("“Test iPhone”"))
        #expect(JoinModel.nodeWordsPlace.contains("Settings › Devices"))
        for text in [JoinModel.wordsDiffer, JoinModel.nodeWordsDiffer] { #expect(text.contains("Cancel here")) }
    }

    @Test("a valid companion QR from either scan entry routes to companion pairing")
    func companionCode() {
        for scan in [false, true] {
            let fixture = Fixture()
            if scan { fixture.model.showScanner() }
            let code = pairingLinkText(expiresIn: 300)
            fixture.model.handleCode("  \(code) \n")
            #expect(fixture.companionCodes == [code])
            #expect(fixture.model.scanNote == nil)
            #expect(fixture.model.step == (scan ? .scan : .instructions))
        }
    }

    @Test("invalid companion QR codes stay in the scanner and never enter relay joining")
    func invalidCompanionCode() {
        let valid = pairingLinkText(expiresIn: 300)
        let invalid = [
            pairingLinkText(expiresIn: -10),
            valid + "&v=1",
            valid.replacingOccurrences(of: "p=48620", with: "p=0"),
            "apassy://pair?v=1&n=/link#apassy_lnk_abc",
            "apassy://pair/wrong/link#apassy_lnk_abc",
            "APASSY://pair/wrong/link#apassy_lnk_abc",
        ]
        for code in invalid {
            let fixture = Fixture()
            fixture.model.showScanner()
            fixture.model.handleCode(code)
            #expect(fixture.companionCodes.isEmpty)
            #expect(fixture.model.step == .scan)
            #expect(fixture.model.scanNote != nil)
        }
    }

    @Test("an unavailable companion flow leaves an actionable scanner note")
    func companionUnavailable() {
        let fixture = Fixture()
        fixture.companionProblem = "Check the existing companion pairing."
        fixture.model.showScanner()
        fixture.model.handleCode(pairingLinkText(expiresIn: 300))
        #expect(fixture.model.step == .scan)
        #expect(fixture.model.scanNote == fixture.companionProblem)
    }

    @Test("a name needs a character and at most 64 bytes")
    func deviceNameProblem() {
        let fixture = Fixture()
        fixture.model.deviceName = ""
        #expect(fixture.model.deviceNameProblem != nil)
        fixture.model.deviceName = String(repeating: "a", count: 65)
        #expect(fixture.model.deviceNameProblem != nil)
        fixture.model.deviceName = String(repeating: "a", count: 64)
        #expect(fixture.model.deviceNameProblem == nil)
        fixture.model.deviceName = "Test iPhone"
        #expect(fixture.model.deviceNameProblem == nil)
    }

    @Test("start shows the safety words, then the passphrase when the Mac confirmed")
    func waitsForTheMac() async throws {
        let fixture = Fixture()
        fixture.model.handleCode(link)
        await fixture.model.start()
        guard case .waiting(let join) = fixture.model.step else {
            Issue.record("expected the waiting step, got \(fixture.model.step)")
            return
        }
        #expect(join.words == ["amber", "marble"])
        #expect(fixture.settings.deviceName == "Test iPhone")
        #expect(await waitUntil { fixture.model.step == .passphrase(team: "Personal") })
    }

    @Test("start sends the answer key of this iPhone with the link; without a key it sends none")
    func sendsTheAnswerKey() async {
        let key = Data([4] + [UInt8](repeating: 9, count: 64))
        let withKey = Fixture(answerKey: { _ in key })
        withKey.model.handleCode(link)
        await withKey.model.start()
        #expect(await withKey.service.attachedAnswerKey() == key)

        let failing = Fixture(answerKey: { _ in throw VaultError(.internal, "no key") })
        failing.model.handleCode(link)
        await failing.model.start()
        #expect(await failing.service.attachedAnswerKey() == nil)
        guard case .waiting = failing.model.step else {
            Issue.record("a missing key stopped the join")
            return
        }
    }

    @Test("start asks for the answer key of the team that the link names")
    func answerKeyOfTheLinkTeam() async {
        let teams = Mutex<[String?]>([])
        let fixture = Fixture(answerKey: { team in
            teams.withLock { $0.append(team) }
            return Data([4] + [UInt8](repeating: 9, count: 64))
        })
        let code = "apassy_lnk_t_7k2m5q4x3c_" + String(repeating: "0123456789abcdef", count: 4)
        fixture.model.handleCode("https://apassy-relay.example/link#\(code)&r=sync")
        await fixture.model.start()
        #expect(teams.withLock { $0 } == ["t_7k2m5q4x3c"])

        let bare = Fixture(answerKey: { team in
            teams.withLock { $0.append(team) }
            return Data([4] + [UInt8](repeating: 9, count: 64))
        })
        bare.model.handleCode(link)
        await bare.model.start()
        #expect(teams.withLock { $0 } == ["t_7k2m5q4x3c", nil])
    }

    @Test("the team of a device link", arguments: [
        ("apassy_lnk_t_7k2m5q4x3c_00ff", "t_7k2m5q4x3c"),
        ("https://relay.example/link#apassy_lnk_t_aaaaaaaaaa_00&r=connect&n=Mac", "t_aaaaaaaaaa"),
        ("apassy_lnk_abc123", nil),
        ("apassy_lnk_t_7k2m5q4x3c", nil),
        ("apassy_lnk_t_7k2m5q4x31_00", nil),
        ("apassy_lnk_t_7K2M5Q4X3C_00", nil),
        ("apassy_lnk_t_7k2m5q4x3c_0G", nil),
        ("no link", nil),
    ])
    func linkTeam(text: String, team: String?) {
        #expect(VaultText.linkTeam(text) == team)
    }

    @Test("an error of the relay while waiting ends in a failure")
    func pollFails() async {
        let fixture = Fixture()
        // Cancel the join on the service, so that the next poll answers with an error.
        fixture.model.handleCode(link)
        await fixture.model.start()
        try? await fixture.service.joinCancel()
        #expect(
            await waitUntil {
                if case .failed = fixture.model.step { return true }
                return false
            })
    }

    @Test("a relay with no copy of the vault offers iCloud Drive to a join for approvals")
    func relayEmptyOffersICloud() async throws {
        let fixture = Fixture(purpose: .approvals)
        await fixture.service.failNextJoin(VaultError(.relayEmpty, "The relay has no copy of this vault yet."))
        fixture.model.handleCode(link)
        await fixture.model.start()
        #expect(fixture.model.step == .failed(title: JoinModel.relayEmptyTitle, message: JoinModel.relayEmptyMessage))
        #expect(fixture.model.offersICloud)
        await fixture.model.endJoin()
        #expect(!fixture.model.offersICloud)
        #expect(try await fixture.service.info().join == nil)

        // A join for the vault: the code is for requests, and only a new code is offered.
        let vault = Fixture()
        await vault.service.failNextJoin(VaultError(.relayEmpty, "The relay has no copy of this vault yet."))
        vault.model.handleCode(link)
        await vault.model.start()
        #expect(!vault.model.offersICloud)
        #expect(
            vault.model.step
                == .failed(
                    title: "This code is for requests",
                    message:
                        "It does not add a vault. Open the vault first, then choose Connect this iPhone in Requests."))
        vault.model.startAgain()
        #expect(vault.model.step == .scan)
    }

    @Test("a wrong passphrase keeps the step with a message")
    func wrongPassphrase() async {
        let fixture = Fixture()
        #expect(await fixture.toPassphrase(link: link))
        await fixture.model.finish(passphrase: "wrong")
        #expect(fixture.model.passphraseMessage == "The passphrase does not open this vault.")
        #expect(fixture.model.step == .passphrase(team: "Personal"))
        await fixture.model.finish(passphrase: "")
        #expect(fixture.model.passphraseMessage == "Type the passphrase.")
    }

    @Test("the right passphrase offers Face ID, and turning it on stores the passphrase")
    func faceIDOn() async {
        let fixture = Fixture()
        #expect(await fixture.toPassphrase(link: link))
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        guard case .faceID(let vault) = fixture.model.step else {
            Issue.record("expected the Face ID step, got \(fixture.model.step)")
            return
        }
        fixture.model.turnOnFaceID()
        #expect(fixture.store.stored(vaultID: vault.id) == PreviewVaultService.passphrase)
        #expect(fixture.settings.faceIDUnlock(vaultID: vault.id))
        #expect(fixture.model.step == .done(vault))

        fixture.model.complete()
        #expect(fixture.finished == [vault])
    }

    @Test("not now keeps the passphrase out of the store")
    func faceIDOff() async {
        let fixture = Fixture()
        #expect(await fixture.toPassphrase(link: link))
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        guard case .faceID(let vault) = fixture.model.step else {
            Issue.record("expected the Face ID step, got \(fixture.model.step)")
            return
        }
        fixture.model.notNow()
        #expect(!fixture.store.hasPassphrase(vaultID: vault.id))
        #expect(!fixture.settings.faceIDUnlock(vaultID: vault.id))
        #expect(fixture.model.step == .done(vault))
    }

    @Test("without biometry the right passphrase ends the flow")
    func noBiometry() async {
        let fixture = Fixture(biometry: .none)
        #expect(await fixture.toPassphrase(link: link))
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        guard case .done = fixture.model.step else {
            Issue.record("expected the done step, got \(fixture.model.step)")
            return
        }
        fixture.model.complete()
        #expect(fixture.finished.count == 1)
    }

    @Test("cancel while waiting cancels the join on the relay")
    func cancelWaiting() async throws {
        let fixture = Fixture()
        fixture.model.handleCode(link)
        await fixture.model.start()
        #expect(try await fixture.service.info().join != nil)
        await fixture.model.cancel()
        #expect(fixture.cancelled == 1)
        #expect(try await fixture.service.info().join == nil)
    }

    @Test("a join that finishes while the app is away leaves the vault closed")
    func finishWhileAway() async throws {
        let fixture = Fixture()
        #expect(await fixture.toPassphrase(link: link))
        fixture.away = true
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        guard case .faceID = fixture.model.step else {
            Issue.record("expected the Face ID offer, got \(fixture.model.step)")
            return
        }
        #expect(try await !fixture.service.info().unlocked)
    }

    // MARK: A node on the tailnet (plan S2–S3 unit N6, contract node-pairing-v1)

    private static let pin = "u7Ri74l_xMBm74XnZDWpOC6Z4p6n4aUqwWmsV6firLE"
    private static let nodeCode = "apassy_lnk_t_7k2m5q4x3c_" + String(repeating: "0123456789abcdef", count: 4)
    /// The Mac's device link of its node: the origin, the code, the pin, and the name.
    private static let nodeLink = "https://100.64.0.7:8444/link#\(nodeCode)&pin=\(pin)&name=Mac%20mini"

    @Test("a node link joins via your Mac with the node's name, and the vault keeps the pin")
    func nodeLink() async throws {
        let fixture = Fixture(biometry: .none)
        fixture.model.handleCode(Self.nodeLink)
        #expect(fixture.model.step == .name(link: Self.nodeLink))
        #expect(fixture.model.scanNote == nil)
        await fixture.model.start()
        guard case .waiting(let join) = fixture.model.step else {
            Issue.record("expected the waiting step, got \(fixture.model.step)")
            return
        }
        #expect(join.node == NodeInfo(origin: "https://100.64.0.7:8444", name: "Mac mini", nodeWords: "noodle monkey dinner sled guitar garden"))
        // The node words of the contract vector (node-pairing-v1 section 4a), for the visual check.
        #expect(fixture.model.nodeWordsLine == "Node words to compare: noodle monkey dinner sled guitar garden")
        #expect(fixture.model.nodeWords == ["noodle", "monkey", "dinner", "sled", "guitar", "garden"])
        #expect(fixture.model.routeText == "via your Mac")
        #expect(fixture.model.nodeLine == "Through Tailscale to Mac mini.")
        #expect(await waitUntil { fixture.model.step == .passphrase(team: "Personal") })
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        guard case .done(let vault) = fixture.model.step else {
            Issue.record("expected the done step, got \(fixture.model.step)")
            return
        }
        #expect(vault.isNode)
        #expect(vault.relayURL == "https://100.64.0.7:8444")
        #expect(vault.pin == Self.pin)
        #expect(vault.nodeName == "Mac mini")
        #expect(fixture.model.syncLine(for: vault) == "Apassy syncs it with Mac mini over Tailscale. Keep Tailscale on to sync.")
        #expect(DeviceRoute.of(vault) == .viaYourMac(name: "Mac mini"))
    }

    @Test("a hosted link says nothing of a Mac on the tailnet")
    func hostedLinkHasNoRoute() async {
        let fixture = Fixture(biometry: .none)
        #expect(await fixture.toPassphrase(link: link))
        #expect(fixture.model.routeText == nil)
        #expect(fixture.model.nodeLine == nil)
        #expect(fixture.model.nodeWordsLine == nil)
        await fixture.model.finish(passphrase: PreviewVaultService.passphrase)
        guard case .done(let vault) = fixture.model.step else {
            Issue.record("expected the done step, got \(fixture.model.step)")
            return
        }
        #expect(!vault.isNode)
        #expect(fixture.model.syncLine(for: vault) == "Apassy syncs it with your Mac.")
        #expect(DeviceRoute.of(vault) == .viaServer(hosted: true))
    }

    @Test("a node that does not answer asks for Tailscale on this iPhone")
    func nodeUnreachable() async {
        let fixture = Fixture()
        await fixture.service.failNextJoin(VaultError(.relayUnreachable, "The relay cannot be reached."))
        fixture.model.handleCode(Self.nodeLink)
        await fixture.model.start()
        #expect(
            fixture.model.step
                == .failed(
                    title: "Your Mac does not answer",
                    message: "Turn on Tailscale on this iPhone to reach your Mac, then try again."))

        // A hosted relay that does not answer keeps its own words.
        let hosted = Fixture()
        await hosted.service.failNextJoin(VaultError(.relayUnreachable, "The relay cannot be reached."))
        hosted.model.handleCode(link)
        await hosted.model.start()
        #expect(hosted.model.step == .failed(title: "The relay does not answer", message: "The relay cannot be reached."))
    }

    /// The same link with the route through Apassy Connect (node-pairing-v1 section 7a).
    private static let dialLink = nodeLink + "&alt=wss://connect.example.test/v1/tunnel/dial/node_aaaaaaaaaa&node=node_aaaaaaaaaa"

    @Test("a link with a Connect route names the failure of its dial; a link without one asks for Tailscale")
    func nodeUnreachableThroughConnect() async {
        #expect(VaultText.hasConnectRoute(Self.dialLink))
        #expect(!VaultText.hasConnectRoute(Self.nodeLink))
        let cases: [(String, ConnectDialState, String, Int)] = [
            (Self.dialLink, .macOffline, "Your Mac is offline. Open Apassy there and unlock the vault.", 1),
            (Self.dialLink, .notOnConnect, "Turn on Tailscale, or join the Connect account of your Mac in Settings.", 1),
            (Self.dialLink, .unused, "Turn on Tailscale on this iPhone to reach your Mac, then try again.", 1),
            // The state is of another link: this one never dials.
            (Self.nodeLink, .macOffline, "Turn on Tailscale on this iPhone to reach your Mac, then try again.", 0),
        ]
        for (link, state, message, reads) in cases {
            let fixture = Fixture()
            await fixture.service.setConnectDial(route: false, state: state)
            await fixture.service.failNextJoin(VaultError(.relayUnreachable, "The relay cannot be reached."))
            fixture.model.handleCode(link)
            await fixture.model.start()
            #expect(fixture.model.step == .failed(title: "Your Mac does not answer", message: message))
            #expect(await fixture.service.connectStatusReads() == reads)
        }
    }

    @Test("while the Mac is awaited, the dial is read once for a silence, not at each poll")
    func pollReadsTheDialOnce() async {
        let fixture = Fixture()
        let silent = VaultError(.relayUnreachable, "The relay cannot be reached.")
        await fixture.service.setConnectDial(route: false, state: .macOffline)
        await fixture.service.failJoinPolls(Array(repeating: silent, count: 5))
        fixture.model.handleCode(Self.dialLink)
        await fixture.model.start()
        #expect(
            await waitUntil {
                fixture.model.waitNote == "Mac mini is offline. Open Apassy there and unlock the vault."
            })
        #expect(await waitUntil { fixture.model.step == .passphrase(team: "Personal") })
        #expect(fixture.model.waitNote == nil)
        #expect(await fixture.service.connectStatusReads() == 1)
    }

    // MARK: The scan of Settings › Apassy Connect

    @Test("a requests code in the scan of the account sends nothing and names the right menu item")
    func requestsCodeInTheAccountScan() async throws {
        for scan in [false, true] {
            for code in [link, Self.nodeLink, Self.dialLink] {
                let fixture = Fixture(purpose: .account)
                if scan { fixture.model.showScanner() }
                fixture.model.handleCode(code)
                #expect(fixture.model.step == (scan ? .scan : .instructions))
                #expect(
                    fixture.model.scanNote
                        == "This code is for requests, not for your account. On your Mac, choose Add Device… › Apassy Connect › iPhone.")
                // `start` has no code to send.
                await fixture.model.start()
                #expect(try await fixture.service.info().join == nil)
                #expect(await fixture.service.attachedAnswerKey() == nil)
                #expect(await fixture.service.connectLinks().isEmpty)
            }
        }
        #expect(JoinModel.accountInstructions.contains("Settings › Devices › Add Device… › Apassy Connect › iPhone."))
    }

    @Test("the scan of the account takes the code of the account")
    func accountCodeInTheAccountScan() async {
        let fixture = Fixture(purpose: .account)
        fixture.model.showScanner()
        fixture.model.handleCode(Self.nodeLink)
        fixture.model.handleCode(ConnectJoinModelTests.code)
        #expect(fixture.model.scanNote == nil)
        #expect(fixture.model.step == .name(link: ConnectJoinModelTests.code))
        await fixture.model.start()
        #expect(await fixture.service.connectLinks() == [ConnectJoinModelTests.code])
        await fixture.model.cancel()
    }

    @Test("a node with another certificate than the pin of the link ends the join")
    func pinMismatch() async {
        let fixture = Fixture()
        let message = "This node's certificate changed. Pair again."
        await fixture.service.failNextJoin(VaultError(.pinMismatch, message))
        fixture.model.handleCode(Self.nodeLink)
        await fixture.model.start()
        #expect(fixture.model.step == .failed(title: "The certificate does not match", message: message))
        #expect(VaultError.Code(rawValue: "pin_mismatch") == .pinMismatch)
    }

    @Test("a node pairing code is for a Mac: the scanner says so and goes on")
    func nodePairingCode() {
        let fixture = Fixture()
        fixture.model.showScanner()
        let pair = "https://100.64.0.7:8444/pair#apassy_tcd_\(String(repeating: "0123456789abcdef", count: 4))&pin=\(Self.pin)"
        fixture.model.handleCode(pair)
        #expect(fixture.model.step == .scan)
        #expect(fixture.model.scanNote == JoinModel.nodePairingNote)
        #expect(VaultText.isPinnedLink(Self.nodeLink))
        #expect(!VaultText.isPinnedLink(link))
        #expect(VaultText.linkTeam(Self.nodeLink) == "t_7k2m5q4x3c")
    }
}
