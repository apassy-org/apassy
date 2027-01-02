import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Observation

/// Adding a vault of the Mac to this iPhone through the relay (contract ios-core-v1, 5.2): the
/// instructions, the scan of the QR code, the name of this iPhone, the two safety words while the
/// Mac confirms, the passphrase, and the offer of Face ID.
///
/// A link of a node (contract node-pairing-v1: the relay inside the Mac app, on the tailnet, with
/// `&pin=` in its fragment) goes the same way; the core checks the pin. The screens then say "via
/// your Mac" with the node's name of the link, and a node that does not answer asks for Tailscale
/// on this iPhone, or says why Apassy Connect did not reach it.
///
/// The code of "Add Device…" of Apassy Connect on the Mac (`apassy_alk_…`, plan s7 unit I1) goes
/// the same way: the name of this iPhone, then the six safety words while the Mac confirms, and this
/// iPhone is a device of the Mac's Connect account. It joins only: it never creates an account,
/// starts a purchase, or asks for an email.
@MainActor
@Observable
final class JoinModel {
    /// Why the owner came: to add a vault ("Add a vault from your Mac"), or to approve agent runs
    /// ("Receive requests from your Mac"). Approvals reach an iPhone through a vault on it, so both
    /// join the same way; they differ in the instructions and the last step. `account` is the scan
    /// of Settings › Apassy Connect: it takes the code of the account only.
    enum Purpose: Equatable {
        case vault
        case approvals
        case account
    }

    /// Whether requests reach this iPhone after the join, as the core read it from the new vault. The
    /// join alone does not prove it.
    enum Requests: Equatable {
        case checking
        case on
        /// The vault has a team for requests, but the key or the entry of this iPhone is not here yet.
        case waiting
        case off
        case unknown

        init(_ list: QuestionsList, vaultID: String) {
            let scoped = list.vaults?.first { $0.vaultID == vaultID }
            let status = scoped?.status ?? list.status
            if scoped?.error != nil || status.relayEnded {
                self = .unknown
            } else if !status.enabled || status.removed {
                self = .off
            } else {
                self = status.hasKey && status.registered ? .on : .waiting
            }
        }

        var label: String {
            switch self {
            case .checking: "Checking"
            case .on: "On"
            case .waiting: "Waiting for your Mac"
            case .off: "Off"
            case .unknown: "Not known"
            }
        }

        /// What it means, and the next step.
        var detail: String? {
            switch self {
            case .checking: nil
            case .on: "This iPhone can receive requests from your Mac."
            case .waiting: "Keep Apassy open on your Mac, then look in Requests."
            case .off: "To turn them on, open Requests and choose Connect this iPhone."
            case .unknown: "Apassy could not read this. Open Requests to see."
            }
        }
    }

    enum Step: Equatable {
        /// What to do on the Mac.
        case instructions
        /// The camera, or paste.
        case scan
        /// The name of this iPhone, before the link goes to the relay.
        case name(link: String)
        /// The link goes to the relay.
        case starting
        /// The Mac shows the same words and waits for the owner to confirm.
        case waiting(JoinInfo)
        /// The Mac confirmed and the copy is here: the passphrase opens it.
        case passphrase(team: String)
        /// The vault is on this iPhone. Face ID unlock is offered.
        case faceID(VaultEntry)
        case done(VaultEntry)
        /// The join ended: the link did not work, the Mac refused, or the words did not match.
        case failed(title: String, message: String)
        /// Apassy Connect: the Mac shows the same six words and waits for the owner to confirm.
        case connectWaiting(ConnectJoin)
        /// Apassy Connect: the Mac confirmed; this iPhone is a device of its account.
        case connectDone(confirmer: String)
    }

    var step: Step = .instructions
    var deviceName: String
    /// Why the last scanned or pasted text was not used. The scanner keeps running.
    private(set) var scanNote: String?
    /// A problem while waiting for the Mac, for example no network. Polling goes on.
    private(set) var waitNote: String?
    /// The answer to a wrong passphrase. The owner tries again.
    private(set) var passphraseMessage: String?
    private(set) var isWorking = false
    /// The node of the link once the core read it (`JoinInfo.node`); nil for a hosted relay.
    private(set) var node: NodeInfo?
    /// Requests of the joined vault, for the last screen.
    private(set) var requests: Requests = .checking
    let biometry: Biometry
    let purpose: Purpose

    @ObservationIgnored private let service: any VaultService
    @ObservationIgnored private let passphraseStore: any PassphraseStore
    @ObservationIgnored private let settings: VaultSettings
    @ObservationIgnored private let pollInterval: Duration
    /// The interval of the Apassy Connect join: 5 s, as connect-account-v1 section 7.2 asks.
    @ObservationIgnored private let connectPollInterval: Duration
    @ObservationIgnored private let now: @MainActor () -> Date
    /// Whether the app is in the background now (`VaultModel.isInBackground`).
    @ObservationIgnored private let isAway: @MainActor () -> Bool
    @ObservationIgnored private let onFinished: @MainActor (VaultEntry) -> Void
    @ObservationIgnored private let onCancel: @MainActor () -> Void
    /// The answer key of this iPhone (X9.63) for the team of the link (nil: the link names none), for
    /// the Mac that confirms the join, when there is one.
    @ObservationIgnored private let answerKey: (@Sendable (_ team: String?) throws -> Data)?
    /// A companion QR scanned here belongs to the approval flow, not the relay.
    @ObservationIgnored private let onCompanionCode: @MainActor (String) -> String?
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var requestsTask: Task<Void, Never>?
    /// The link of this join carries the Connect route, so its dial can say why the Mac is silent.
    @ObservationIgnored private var linkDials = false
    /// The code of this join is one of the Apassy Connect account: no text names a relay.
    private(set) var joinsAccount = false
    /// The passphrase that opened the copy, only until the owner answers the Face ID offer.
    @ObservationIgnored private var openedWith: String?

    init(
        service: any VaultService, passphraseStore: any PassphraseStore, settings: VaultSettings, biometry: Biometry,
        deviceName: String, purpose: Purpose = .vault, pollInterval: Duration = .seconds(2), connectPollInterval: Duration = .seconds(5),
        now: @escaping @MainActor () -> Date = { Date() },
        isAway: @escaping @MainActor () -> Bool = { false },
        answerKey: (@Sendable (_ team: String?) throws -> Data)? = nil,
        onFinished: @escaping @MainActor (VaultEntry) -> Void, onCancel: @escaping @MainActor () -> Void,
        onCompanionCode: @escaping @MainActor (String) -> String? = { _ in
            "This code pairs this iPhone with a Mac on Wi-Fi."
        }
    ) {
        self.service = service
        self.passphraseStore = passphraseStore
        self.settings = settings
        self.biometry = biometry
        self.deviceName = deviceName
        self.purpose = purpose
        self.pollInterval = pollInterval
        self.connectPollInterval = connectPollInterval
        self.now = now
        self.isAway = isAway
        self.onFinished = onFinished
        self.onCancel = onCancel
        self.answerKey = answerKey
        self.onCompanionCode = onCompanionCode
    }

    // MARK: The link

    func showScanner() {
        scanNote = nil
        step = .scan
    }

    /// Classify the scanned or pasted code (`ApassyCode`, the one classifier of every scanner)
    /// and send it to its flow. A companion link never goes to the relay, even when its text
    /// contains a relay token.
    func handleCode(_ text: String) {
        switch step {
        case .instructions, .scan: break
        default: return
        }
        let code = ApassyCode.classify(text, now: now())
        switch code {
        case .wifiPairing:
            scanNote = onCompanionCode(text.trimmingCharacters(in: .whitespacesAndNewlines))
        case .deviceLink where purpose == .account:
            // A requests code adds nothing to an account: it stays here, and nothing is sent.
            scanNote = Self.requestsCodeNote
        case .deviceLink(let link):
            scanNote = nil
            node = nil
            joinsAccount = false
            step = .name(link: link.text)
        case .connect(let connectCode):
            // Apassy Connect: the same name step, then the words of the account.
            scanNote = nil
            node = nil
            joinsAccount = true
            step = .name(link: connectCode)
        case .nodePairing, .unusable, .notApassy:
            scanNote = code.problem
        }
    }

    /// The one place on the Mac for every code: Settings › Devices, "Add Device…".
    static let approvalsInstructions =
        "\(ApassyCode.macPlace) Choose Apassy Connect or Self-hosted, then iPhone. The Mac shows a QR code."

    /// The item of that menu for the code of the Connect account.
    static let accountPlace = "\(ApassyCode.macPlace) › Apassy Connect › iPhone"
    static let accountInstructions = "\(accountPlace). The Mac shows a QR code."

    /// A requests code in the scan of the Connect account.
    static let requestsCodeNote =
        "This code is for requests, not for your account. On your Mac, choose Add Device… › Apassy Connect › iPhone."

    /// Approvals come through a vault on this iPhone.
    static let approvalsVaultNote = "Requests come with a vault of your Mac, so this adds that vault too."

    /// A vault that syncs through iCloud Drive comes from Files first; Requests then connects it with
    /// the same code.
    static let approvalsICloudNote =
        "Vault in iCloud Drive? Open it from iCloud first, then select Connect this iPhone in Requests."

    /// The core's reason for a text that is not a Connect code (`link_invalid` of
    /// `ios/ApassyCore/src/core/connect.rs`; a model test pins it to that file).
    static let connectCodeInvalid = ApassyCode.connectInvalidText

    /// A node pairing code (`/pair#`) makes a team on a Linux node for a Mac; an iPhone joins with
    /// the Mac's device link.
    static let nodePairingNote = ApassyCode.nodePairingText

    // MARK: The words

    /// "Check the two words": a link with a handoff has six.
    static func wordsTitle(_ words: [String]) -> String {
        switch words.count {
        case 2: "Check the two words"
        case 6: "Check the six words"
        default: "Check the words"
        }
    }

    /// Where the other words are, and when to confirm.
    var wordsPlace: String {
        "Your Mac shows the same words where you made the code. Confirm “\(trimmedDeviceName)” there only if every word matches."
    }

    static let wordsDiffer =
        "If a word differs, select Cancel here and refuse this iPhone on the Mac. Another device may have read the code."

    /// The node words have another place on the Mac than the words of the join.
    static let nodeWordsPlace = "Your Mac shows these in Settings › Devices, at Node Words."
    static let nodeWordsDiffer = "If a word differs, another computer may answer. Select Cancel here and refuse this iPhone on the Mac."
    static let nodeWordsDifferAfter =
        "If a word differs, another computer may answer. Remove this iPhone on the Mac and join again."

    // MARK: Via your Mac

    /// The route word of the waiting and the last screen: "via your Mac" for a node, nil for a
    /// hosted relay.
    var routeText: String? { node == nil ? nil : DeviceRoute.viaYourMac(name: nil).text }

    /// The line about the node: "Through Tailscale to <name>.", nil for a hosted relay.
    var nodeLine: String? { node.flatMap { DeviceRoute.viaYourMac(name: $0.name).detail } }

    /// The node words of the link's node, to compare with the Mac, nil for a hosted relay.
    var nodeWordsLine: String? { DeviceRoute.nodeWordsLine(node) }

    /// The same words one by one, for the word box.
    var nodeWords: [String]? { node?.nodeWords.map { $0.split(separator: " ").map(String.init) } }

    /// The line of the last screen: how the vault syncs from now on.
    func syncLine(for vault: VaultEntry) -> String {
        guard vault.isNode || node != nil else { return "Apassy syncs it with your Mac." }
        let name = vault.nodeName ?? node?.name
        return name.map { "Apassy syncs it with \($0) over Tailscale. Keep Tailscale on to sync." }
            ?? "Apassy syncs it with your Mac over Tailscale. Keep Tailscale on to sync."
    }

    /// Why the node of the link does not answer, and what to do. Reads the state of the dial.
    private func unreachableNote() async -> String {
        await MacReach.unreachableNote(mac: node?.name, dials: linkDials, service: service)
    }

    // MARK: The name

    var trimmedDeviceName: String {
        deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Why the name cannot be used, or nil. The core takes at most 64 bytes.
    var deviceNameProblem: String? { Self.deviceNameProblem(deviceName) }

    /// Why `name` cannot be the name of this iPhone, or nil.
    static func deviceNameProblem(_ name: String) -> String? {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty { return "Type a name for this iPhone." }
        if name.utf8.count > 64 { return "Use a shorter name." }
        if name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) {
            return "Use a name with no control character."
        }
        return nil
    }

    // MARK: Waiting for the Mac

    /// Send the link with the name of this iPhone, then wait for the Mac.
    func start() async {
        guard case .name(let link) = step, deviceNameProblem == nil else { return }
        step = .starting
        waitNote = nil
        linkDials = VaultText.hasConnectRoute(link)
        if connectLinkCode(link) != nil { return await startConnect(link) }
        do {
            let join = try await service.joinStart(
                link: link, deviceName: trimmedDeviceName, answerKey: try? answerKey?(VaultText.linkTeam(link)))
            settings.deviceName = trimmedDeviceName
            node = join.node
            show(join)
        } catch let error as VaultError where error.code == .relayUnreachable && VaultText.isPinnedLink(link) {
            // The node of the link did not answer: Tailscale is off on this iPhone, or the dial of
            // Apassy Connect says why.
            stopPolling()
            let message = await unreachableNote()
            guard step == .starting else { return }
            step = .failed(title: "Your Mac does not answer", message: message)
        } catch {
            fail(error)
        }
    }

    private func show(_ join: JoinInfo) {
        switch join.state {
        case .waiting:
            step = .waiting(join)
            startPolling()
        case .ready:
            stopPolling()
            passphraseMessage = nil
            step = .passphrase(team: join.team)
        }
    }

    private func startPolling() {
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            await self?.poll()
        }
    }

    private func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    /// Ask the relay every 2 s until the Mac confirmed. A network problem is a note; the link has
    /// its own end, so the owner is not left waiting past it.
    private func poll() async {
        // Read once for each time that the node stops answering, not at each poll.
        var unreachable: String?
        while !Task.isCancelled {
            try? await Task.sleep(for: pollInterval)
            guard !Task.isCancelled, case .waiting(let current) = step else { return }
            do {
                let join = try await service.joinPoll()
                guard !Task.isCancelled else { return }
                waitNote = nil
                unreachable = nil
                if join.state == .ready {
                    pollTask = nil
                    passphraseMessage = nil
                    step = .passphrase(team: join.team)
                    return
                }
                step = .waiting(join)
            } catch let error as VaultError where error.code == .relayUnreachable || error.code == .rateLimited {
                if error.code == .relayUnreachable, node != nil {
                    if unreachable == nil { unreachable = await unreachableNote() }
                    guard !Task.isCancelled, case .waiting = step else { return }
                    waitNote = unreachable
                } else {
                    waitNote = error.message
                }
                if now().timeIntervalSince1970 > TimeInterval(current.expiresAt) + 5 {
                    pollTask = nil
                    step = .failed(
                        title: "The link has expired",
                        message: ApassyCode.macPlace)
                    return
                }
            } catch {
                guard !Task.isCancelled else { return }
                pollTask = nil
                fail(error)
                return
            }
        }
    }

    /// The seconds until the link ends, for the waiting screen.
    func secondsLeft(_ join: JoinInfo, at date: Date) -> Int {
        max(0, Int(TimeInterval(join.expiresAt) - date.timeIntervalSince1970))
    }

    /// The seconds until the Connect code ends.
    func secondsLeft(_ join: ConnectJoin, at date: Date) -> Int {
        max(0, Int(TimeInterval(join.expiresAt) - date.timeIntervalSince1970))
    }

    // MARK: Apassy Connect

    /// Send the code with the name of this iPhone and its account key, then wait for the Mac.
    private func startConnect(_ code: String) async {
        do {
            let join = try await service.connectJoin(link: code, deviceName: trimmedDeviceName)
            settings.deviceName = trimmedDeviceName
            step = .connectWaiting(join)
            stopPolling()
            pollTask = Task { [weak self] in await self?.pollConnect() }
        } catch {
            fail(error)
        }
    }

    /// Ask every 5 s until the Mac confirmed or refused. A network problem is a note until the code
    /// ends.
    private func pollConnect() async {
        while !Task.isCancelled {
            try? await Task.sleep(for: connectPollInterval)
            guard !Task.isCancelled, case .connectWaiting(let current) = step else { return }
            do {
                let join = try await service.connectJoinPoll()
                guard !Task.isCancelled else { return }
                waitNote = nil
                if join.state == .confirmed {
                    pollTask = nil
                    step = .connectDone(confirmer: join.confirmer)
                    return
                }
                step = .connectWaiting(join)
            } catch let error as VaultError where error.code == .relayUnreachable || error.code == .rateLimited {
                waitNote = error.message
                if now().timeIntervalSince1970 > TimeInterval(current.expiresAt) + 5 {
                    pollTask = nil
                    step = .failed(
                        title: "The code has expired",
                        message: "\(ApassyCode.macPlace) and make a new code.")
                    return
                }
            } catch {
                guard !Task.isCancelled else { return }
                pollTask = nil
                fail(error)
                return
            }
        }
    }

    // MARK: The passphrase

    /// Open the copy. A wrong passphrase keeps the download: the owner tries again.
    func finish(passphrase: String) async {
        guard case .passphrase = step, !isWorking else { return }
        guard !passphrase.isEmpty else {
            passphraseMessage = "Type the passphrase."
            return
        }
        isWorking = true
        defer { isWorking = false }
        do {
            let vault = try await service.joinFinish(passphrase: passphrase)
            // The core selects and unlocks the new vault. When the app went away meanwhile, it
            // must not stay open in the background: the lock screen shows after Continue.
            if isAway() { try? await service.lock() }
            passphraseMessage = nil
            readRequests(of: vault)
            if biometry != .none {
                openedWith = passphrase
                step = .faceID(vault)
            } else {
                step = .done(vault)
            }
        } catch let error as VaultError where error.code == .wrongPassphrase || error.code == .invalidInput {
            passphraseMessage = error.message
        } catch {
            fail(error)
        }
    }

    private func readRequests(of vault: VaultEntry) {
        requests = .checking
        requestsTask = Task { [weak self, service] in
            let list = try? await service.questionsList()
            self?.requests = list.map { Requests($0, vaultID: vault.id) } ?? .unknown
        }
    }

    // MARK: Face ID

    /// Store the passphrase behind Face ID for the lock screen.
    func turnOnFaceID() {
        guard case .faceID(let vault) = step else { return }
        if let passphrase = openedWith {
            do {
                try passphraseStore.save(passphrase, vaultID: vault.id)
                settings.setFaceIDUnlock(true, vaultID: vault.id)
            } catch {
                passphraseMessage = error.localizedDescription
            }
        }
        openedWith = nil
        step = .done(vault)
    }

    func notNow() {
        guard case .faceID(let vault) = step else { return }
        openedWith = nil
        step = .done(vault)
    }

    /// The owner selects Continue on the last screen.
    func complete() {
        switch step {
        case .done(let vault): onFinished(vault)
        // Apassy Connect adds no vault: the flow closes.
        case .connectDone: onCancel()
        default: break
        }
    }

    // MARK: Ending

    /// Leave the flow. A join that waits is cancelled on the relay.
    func cancel() async {
        stopPolling()
        openedWith = nil
        switch step {
        case .waiting, .passphrase, .starting:
            try? await service.joinCancel()
            try? await service.connectJoinCancel()
        case .connectWaiting:
            try? await service.connectJoinCancel()
        default:
            break
        }
        onCancel()
    }

    /// The relay has no copy of the vault: the Mac keeps it in iCloud Drive (or on the Mac only).
    /// A join for approvals then offers "Vault in iCloud Drive" (`root.approvalsFromICloud`).
    private(set) var offersICloud = false

    static let relayEmptyTitle = "Open the vault from iCloud Drive"
    static let relayEmptyMessage =
        "Your Mac keeps this vault out of the relay. Open it from iCloud Drive, then select Connect this iPhone in Requests."

    /// The same answer to a join for a vault: the code only connects a vault that is here already.
    static let requestsCodeTitle = "This code is for requests"
    static let requestsCodeMessage =
        "It does not add a vault. Open the vault first, then choose Connect this iPhone in Requests."

    /// Before "Vault in iCloud Drive" of a failed join: the join ends on the relay, so the device
    /// key of this try leaves memory.
    func endJoin() async {
        stopPolling()
        offersICloud = false
        try? await service.joinCancel()
    }

    /// After a failure: scan a new code.
    func startAgain() {
        stopPolling()
        offersICloud = false
        scanNote = nil
        waitNote = nil
        node = nil
        step = .scan
    }

    private func fail(_ error: any Error) {
        stopPolling()
        var message = error.localizedDescription
        let title: String
        offersICloud = false
        switch (error as? VaultError)?.code {
        case .relayEmpty? where purpose == .approvals:
            title = Self.relayEmptyTitle
            message = Self.relayEmptyMessage
            offersICloud = true
        case .relayEmpty?:
            title = Self.requestsCodeTitle
            message = Self.requestsCodeMessage
        case .linkInvalid?: title = "This code does not work"
        case .pinMismatch?: title = "The certificate does not match"
        case .joinRefused?: title = "The Mac did not add this iPhone"
        case .alreadyConnected?: title = "This iPhone is on Apassy Connect already"
        case .safetyMismatch?: title = "The words do not match"
        case .relayUnreachable?: title = joinsAccount ? "Apassy Connect does not answer" : "The relay does not answer"
        case .unsupportedSchema?: title = "Update Apassy"
        default: title = "This iPhone was not added"
        }
        step = .failed(title: title, message: message)
    }
}
