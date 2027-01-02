import ApassyCompanionKit
import ApassyVaultKit
import Foundation
import Observation

/// Current system permission, read without showing the permission prompt.
enum RequestNotificationAuthorization: Equatable {
    case notDetermined, denied, allowed, quiet
}

/// Notification permission and the APNs registration (`PushRegistrar` in the app).
@MainActor
protocol PushPermission: AnyObject {
    func authorization() async -> RequestNotificationAuthorization
    func observeRegistrationFailures(_ handler: @escaping @MainActor (String) -> Void)
    func setRequestsVisible(_ visible: Bool)
    func observeForegroundRequests(_ handler: @escaping @MainActor () -> Void)
    /// Snapshot only the delivered private request alerts before reading the request list.
    func deliveredRequestIdentifiers() async -> [String]
    func removeDeliveredRequests(identifiers: [String])
    /// Ask iOS once; true when the owner allows notifications.
    func requestAuthorization() async -> Bool
    /// Ask iOS for a device token. It arrives in `QuestionsModel.receivePushToken`.
    func registerForPushes()
    /// Tell iOS to deliver no more pushes to Apassy (`unregisterForRemoteNotifications`).
    func unregisterForPushes()
    /// The APNs environment of this build.
    var environment: PushEnvironment { get }
    /// Call `handler` when the owner opens a notification of a question.
    func observeOpens(_ handler: @escaping @MainActor () -> Void)
}

/// Current owner choices derived from the authenticated v1 item facts.
struct AnswerBar: Equatable {
    struct Choice: Equatable, Identifiable {
        let answer: RemoteAnswer
        let label: String
        /// Dismissal actions use the destructive role.
        var destructive = false

        var id: String { "\(answer.kind.rawValue)-\(answer.itemID ?? "")-\(answer.environment?.rawValue ?? "")" }
    }

    var deny: Choice
    var secondaryApproval: Choice?
    /// First approval; the second approval is present for unknown environments.
    var primary: Choice?
    var menu: [Choice]
    /// Which credential the two answers label, on a card with several without a label.
    var labelNote: String?

    /// Unknown item facts take precedence over confirmed production items. "Allow as dev"
    /// and "Allow as prod" name no item: the Mac labels the first unconfirmed item, and the
    /// others ask at a later run, as on the Mac. "Allow once" labels nothing.
    static func make(for card: QuestionCard) -> AnswerBar {
        let items = card.question.items.filter(\.unconfirmed)
        let unknown = !items.isEmpty
        let others = items.count - 1
        return AnswerBar(
            deny: Choice(answer: RemoteAnswer(kind: .deny), label: "Dismiss", destructive: true),
            secondaryApproval: unknown ? Choice(answer: RemoteAnswer(kind: .approveAsProduction), label: "Allow as prod") : nil,
            primary: Choice(answer: RemoteAnswer(kind: unknown ? .approveAsDevelopment : .approve), label: unknown ? "Allow as dev" : "Allow"),
            menu: (others > 0 ? [Choice(answer: RemoteAnswer(kind: .approve), label: "Allow once")] : [])
                + [Choice(answer: RemoteAnswer(kind: .denyWithComment), label: "Dismiss with comment", destructive: true)],
            labelNote: others > 0
                ? "\"Allow as dev\" and \"Allow as prod\" label \"\(items[0].name)\". "
                    + (others == 1 ? "The other credential asks" : "The other credentials ask") + " next time."
                : nil)
    }

}

/// How a question ended, or what this iPhone did with it: it takes the place of the answer bar.
struct QuestionOutcome: Equatable {
    enum Tone: Equatable {
        case allowed
        case denied
        case neutral
    }

    var text: String
    var tone: Tone
}

/// A vault on this iPhone with a questions team whose questions are not open now.
struct LockedVault: Equatable, Identifiable {
    let id: String
    let name: String

    /// The row in Decisions.
    var text: String { "\(name) is locked. Unlock to see its questions." }

    /// The one row of the locked vaults whose passphrase is stored behind Face ID.
    static func faceIDText(_ vaults: [LockedVault]) -> String {
        let names = vaults.map(\.name).joined(separator: ", ")
        return vaults.count == 1
            ? "\(names) is locked. Unlock with Face ID to see its questions."
            : "\(names) are locked. Unlock with Face ID to see their questions."
    }
}

/// A vault whose questions team is on a node (the relay inside a Mac app on the tailnet, a pinned
/// origin) that this iPhone cannot reach now: most often Tailscale is off on this iPhone. Requests
/// shows one quiet line for these, never a card (plan S2–S3, unit N6).
struct UnreachableNode: Equatable, Identifiable {
    /// The vault ID.
    let id: String
    let vaultName: String
    /// The node's name from its pairing link, when the vault entry keeps one.
    let nodeName: String?
}

/// The route of the questions of one vault, for Settings > Devices.
struct QuestionRoute: Equatable, Identifiable {
    let vault: QuestionsVault
    let route: DeviceRoute

    var id: String { vault.vaultID }

    /// "Node words to compare: …" for a team on a node, to compare with the Mac. Nil for a hosted team.
    var nodeWordsLine: String? { DeviceRoute.nodeWordsLine(vault.status.node) }
}

/// Questions through the relay on this iPhone (contract relay-questions-v1, section 13): the list
/// of the questions of the vaults, the answer bar, Face ID for the answers that give authority, the
/// answer key of each questions team, the notifications, and the connection of a vault from iCloud
/// Drive to its notifications team.
///
/// A core that keeps the questions of every unlocked vault lists them all (`vaults`), and each
/// answer names the vault of its question. An older core lists the selected vault only; then the
/// push token and its removal reach the team of each vault when that vault is selected.
@MainActor
@Observable
final class QuestionsModel {
    enum Phase: Equatable {
        case loading
        /// The vault has no questions team: connect this iPhone.
        case off
        case ready
        /// The vault is locked: its questions show after the unlock.
        case locked
        case failed(String)
    }

    /// What happened to this iPhone's answer to a question.
    enum Delivery: Equatable {
        case sending
        /// The relay took it; the settle says whether it counted.
        case sent(AnswerKind)
        case failed(String)
    }

    /// Connecting a vault from iCloud Drive to its notifications team (plan §A7).
    enum AttachStep: Equatable {
        /// A valid companion QR is prepared. Dismiss the relay sheet before showing its flow.
        case companion
        /// A code of Apassy Connect: dismiss the sheet, then the join of Connect takes it
        /// (`RootModel.joinConnect`).
        case connect(String)
        case starting
        /// The Mac shows the same words and waits for the owner to confirm.
        case waiting(AttachInfo)
        case attached
        case failed(String)
    }

    enum NotificationStatus: Equatable {
        /// No vault on this iPhone sends its requests through the relay: nothing can notify.
        case off, checking, permissionRequired, denied, noRelayVault, registering, waitingForVault, ready, quiet
        case failed(String)
    }

    static let notificationsKey = "ApassyQuestionNotifications"
    /// The vaults on this iPhone that were seen with a questions team (vault IDs only). A relay
    /// vault always has one; an iCloud vault has one after "Connect this iPhone".
    static let questionVaultsKey = "ApassyQuestionVaults"
    /// Notifications were turned off: the token must leave every questions team, also the teams
    /// of the vaults that are not open now.
    static let pushClearKey = "ApassyQuestionPushClear"
    /// The teams that the token already left since then.
    static let pushClearedKey = "ApassyQuestionPushCleared"
    /// The vaults whose team keeps the token until they open on this iPhone (vault IDs), as the
    /// core said at the last clear.
    static let pushPendingKey = "ApassyQuestionPushPending"
    /// A long poll that ends sooner than this without news did not wait: the next one waits
    /// after a pause that grows to `maxWaitPause`.
    static let quickWait: Duration = .seconds(1)
    static let maxWaitPause: Duration = .seconds(30)

    private(set) var attachNotice: String?
    private(set) var phase = Phase.loading
    /// The selected vault.
    private(set) var status = QuestionsStatus.off
    /// The last list was read: `status` is of `statusVaultID`, not of an earlier read or a default.
    @ObservationIgnored private var statusIsRead = false
    @ObservationIgnored private var statusVaultID: String?
    /// The last list failed because a relay refused this iPhone as removed.
    private var readSaysRemoved = false
    /// The questions of every vault in the list.
    private(set) var questions: [RemoteQuestion] = []
    let access: AccessRequestsModel
    let credentials: CredentialRequestsModel
    let declarations: DeclarationRequestsModel
    /// The vaults whose questions the core keeps; empty with an older core (the selected vault).
    private(set) var vaults: [QuestionsVault] = []
    private var scopedDeliveries: [String: Delivery] = [:]
    /// Compatibility for detail callers. Ambiguous qids have no unqualified alias.
    var deliveries: [String: Delivery] {
        var result = scopedDeliveries
        for question in questions where questions.filter({ $0.qid == question.qid }).count == 1 {
            result[question.qid] = scopedDeliveries[question.requestIdentity]
        }
        return result
    }
    private(set) var receiptQuestions: [RemoteQuestion] = []
    /// The ended questions whose card the owner closed with Done (request identities).
    private(set) var closedReceipts: Set<String> = []
    private(set) var isRefreshing = false
    private(set) var refreshError: String?
    private(set) var lastUpdated: Date?
    private(set) var historyVaults: [RequestHistoryVault] = []
    private(set) var historyLoading = false
    private(set) var historyError: String?
    var history: [RequestHistoryEntry] {
        historyVaults.filter { $0.availability == .available }.flatMap(\.entries)
            .sorted { $0.lastSeenAt == $1.lastSeenAt ? $0.id < $1.id : $0.lastSeenAt > $1.lastSeenAt }
    }
    @ObservationIgnored private var historyGeneration = 0
    @ObservationIgnored private var listGeneration = 0
    private(set) var attach: AttachStep?
    /// A problem with the answer key or the notifications, for a line under the list.
    private(set) var notice: String?
    /// Owner preference. Effective delivery is described by `notificationStatus`.
    private(set) var notificationsOn: Bool
    private(set) var notificationStatus: NotificationStatus = .off
    /// Notifications are off, but the teams of these vaults keep the token until each opens on this
    /// iPhone (names).
    private(set) var notificationsPending: [String] = []
    /// Counts private notification opens; Requests returns to its refreshed list.
    private(set) var focusRequests = 0
    /// The name of this iPhone that a connection gives the Mac, so that two devices are told apart.
    var deviceName: String
    /// The vaults on this iPhone with a questions team whose questions the core does not hold now:
    /// not unlocked in this session, or a lock or a suspend dropped them. Each shows one row
    /// "<vault> is locked." with Unlock. Empty with an older core.
    private(set) var lockedVaults: [LockedVault] = []
    /// The locked vaults whose questions open now (Face ID, then the core).
    private(set) var opening: Set<String> = []
    /// The vaults whose node did not answer at the last read (`UnreachableNode`). Empty when every
    /// node answered, and for the vaults of a hosted relay: their failure keeps its own row.
    private(set) var unreachableNodes: [UnreachableNode] = []
    /// The Connect dial as it was when the nodes stopped answering (`setUnreachable`); nil: not read.
    private var dialStatus: ConnectStatus?
    @ObservationIgnored private var dialTask: Task<Void, Never>?
    /// Counts the reads of the dial and each end of the silence: a late answer of an earlier one goes.
    @ObservationIgnored private var dialGeneration = 0
    /// The vault whose passphrase sheet shows; nil closes it.
    var unlockPrompt: LockedVault?

    @ObservationIgnored private let service: any VaultService
    @ObservationIgnored private let signers: any AnswerSigners
    @ObservationIgnored private weak var push: (any PushPermission)?
    /// The summary keys for the Notification Service Extension (push-gateway-v1 section 12).
    @ObservationIgnored private let summaryKeys: (any PushSummaryKeyStore)?
    @ObservationIgnored private let defaults: any SettingsStore
    /// Keeps the name of a connection for the next one.
    @ObservationIgnored private let onDeviceName: @MainActor (String) -> Void
    @ObservationIgnored private let now: @MainActor () -> Date
    @ObservationIgnored private let retryInterval: Duration
    /// The time and the pauses of `watch`. Only tests replace them.
    @ObservationIgnored var watchNow: @MainActor () -> ContinuousClock.Instant = { ContinuousClock.now }
    @ObservationIgnored var watchSleep: @MainActor (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    @ObservationIgnored private let onCompanionCode: @MainActor (String) -> String?
    @ObservationIgnored private var attachTask: Task<Void, Never>?
    /// A response belongs only to the scanner attempt that started it. Cancelling/dismissing
    /// invalidates even a service call that cannot be cancelled while it awaits the relay.
    @ObservationIgnored private var attachGeneration = 0
    @ObservationIgnored private var askedForToken = false
    /// The APNs token of this launch, and the questions teams that got it.
    @ObservationIgnored private var pushToken: Data?
    @ObservationIgnored private var tokenTeams: Set<String> = []
    /// Whether the core lists every vault that it keeps (`QuestionsList.vaults`).
    @ObservationIgnored private var listsEveryVault = false
    @ObservationIgnored private var focusPending = false
    /// Runs after each list that was read: what the core knows of the Macs can be new.
    @ObservationIgnored var onRead: (@MainActor () -> Void)?
    private var sentAt: [String: Date] = [:]
    @ObservationIgnored private var notificationAuthorization: RequestNotificationAuthorization?
    @ObservationIgnored private var notificationStatusTask: Task<Void, Never>?
    @ObservationIgnored private var alertReconciliationTask: Task<Void, Never>?
    @ObservationIgnored private var registrationFailure: String?
    @ObservationIgnored private var notificationGeneration = 0
    @ObservationIgnored private var requestsVisible = false
    /// Parent tab selection and sheet lifecycle. Local list appearance cannot bypass this gate.
    @ObservationIgnored private var requestsPresented = false
    /// The vault model of this iPhone: its vaults, the lock, and the passphrases behind Face ID.
    @ObservationIgnored private(set) weak var vault: VaultModel?
    /// Opens the questions of the other vaults after the selected vault opened.
    @ObservationIgnored private var reopenTask: Task<Void, Never>?
    /// Counts the opens and the locks of the vault: work of an earlier one stops.
    @ObservationIgnored private var openGeneration = 0
    /// The vaults whose stored passphrase did not open them: Unlock asks for the passphrase.
    private var faceIDFailed: Set<String> = []
    /// The vaults whose questions_unlock said that they have no questions team, in this launch.
    @ObservationIgnored private var withoutQuestions: Set<String> = []

    init(
        service: any VaultService, signers: any AnswerSigners, push: (any PushPermission)?, deviceName: String,
        defaults: any SettingsStore = UserDefaults.standard, now: @escaping @MainActor () -> Date = { Date() },
        retryInterval: Duration = .seconds(2),
        summaryKeys: (any PushSummaryKeyStore)? = KeychainPushSummaryKeyStore.forThisApp(watch: false),
        onCompanionCode: @escaping @MainActor (String) -> String? = { _ in
            "This code pairs this iPhone with a Mac on Wi-Fi."
        },
        onDeviceName: @escaping @MainActor (String) -> Void = { _ in }
    ) {
        self.service = service
        self.signers = signers
        self.access = AccessRequestsModel(service:service,signers:signers)
        self.credentials = CredentialRequestsModel(service: service, signers: signers)
        self.declarations = DeclarationRequestsModel(service: service, signers: signers)
        self.push = push
        self.summaryKeys = summaryKeys
        self.deviceName = deviceName
        self.onDeviceName = onDeviceName
        self.defaults = defaults
        self.now = now
        self.retryInterval = retryInterval
        self.onCompanionCode = onCompanionCode
        notificationsOn = defaults.bool(forKey: Self.notificationsKey)
        notificationStatus = notificationsOn ? .checking : .off
        let primaryTeam: @MainActor (String) -> String? = { [weak self] id in
            self?.vaults.first { $0.vaultID == id }?.status.teamID
        }
        access.primaryTeam = primaryTeam
        credentials.primaryTeam = primaryTeam
        declarations.primaryTeam = primaryTeam
        push?.observeOpens { [weak self] in self?.notificationOpened() }
        push?.observeForegroundRequests { [weak self] in
            Task { await self?.refresh() }
        }
        push?.observeRegistrationFailures { [weak self] message in
            guard let self, self.notificationsOn else { return }
            self.registrationFailure = message
            self.updateNotificationStatus()
        }
    }

    /// One answer key for every team: the tests with one vault.
    convenience init(
        service: any VaultService, signer: any AnswerSigner, push: (any PushPermission)?, deviceName: String,
        defaults: any SettingsStore = UserDefaults.standard, now: @escaping @MainActor () -> Date = { Date() },
        retryInterval: Duration = .seconds(2),
        onCompanionCode: @escaping @MainActor (String) -> String? = { _ in
            "This code pairs this iPhone with a Mac on Wi-Fi."
        }
    ) {
        self.init(
            service: service, signers: SharedAnswerSigners(signer: signer), push: push, deviceName: deviceName,
            defaults: defaults, now: now, retryInterval: retryInterval, onCompanionCode: onCompanionCode)
    }

    /// The vaults of the list: each vault that the core keeps, or the selected vault.
    var contexts: [QuestionsVault] {
        vaults.isEmpty ? [QuestionsVault(vaultID: "", vaultName: "", status: status)] : vaults
    }

    /// Whether the rows name their vault: the questions of two vaults or more show.
    var namesVaults: Bool { vaults.count >= 2 }

    /// Whether "Connect this iPhone" is offered: the selected vault has no questions team, or this
    /// iPhone was removed from it (its row in the vault says so, or its relay).
    var canConnect: Bool {
        switch phase {
        case .off, .failed: true
        // A node that does not answer is no missing team: the list did not read it.
        case .ready: selectedIsRemoved || readSaysRemoved || (unreachableNodes.isEmpty && !status.enabled)
        case .loading, .locked: false
        }
    }

    /// Whether this iPhone was removed from the questions team of the selected vault. The removal
    /// may never reach the vault on this iPhone: then only the relay's refusal of that vault says it.
    private var selectedIsRemoved: Bool {
        if status.removed { return true }
        guard status.enabled, let id = vault?.vault?.id ?? vaults.first(where: { $0.status == status })?.vaultID
        else { return false }
        return vaults.contains { $0.vaultID == id && $0.error == VaultError.Code.removed.rawValue }
    }

    /// Whether `team` is the questions team of another vault that still works: its answer key stays.
    private func isTeamOfAnotherVault(_ team: String?) -> Bool {
        guard let team, let selected = vault?.vault?.id else { return false }
        return vaults.contains {
            $0.vaultID != selected && $0.status.teamID == team && !$0.status.removed
                && $0.error != VaultError.Code.removed.rawValue
        }
    }

    /// Whether the failure of `vault` is its node that does not answer: shown by the quiet line of
    /// `unreachableLine`, not as "unavailable".
    func isUnreachableNode(_ vault: QuestionsVault) -> Bool {
        vault.status.node != nil && vault.error == VaultError.Code.relayUnreachable.rawValue
    }

    /// The quiet line of Requests and Settings > Devices while a node does not answer, or nil.
    var unreachableLine: String? {
        let managed = Set((vault?.vaults ?? []).filter(\.isConnect).map(\.id))
        return DeviceRoute.unreachableLine(
            unreachableNodes, connect: dialStatus, managed: unreachableNodes.allSatisfy { managed.contains($0.id) })
    }

    /// The open vault belongs to the Apassy Connect account: no text names a relay.
    private var isManaged: Bool { vault?.vault?.isConnect == true }

    /// Keep the nodes that do not answer. The state of the dial is read when they stop answering
    /// and when the owner asks again (`manual`), never at each poll.
    private func setUnreachable(_ nodes: [UnreachableNode], manual: Bool = false) {
        let began = unreachableNodes.isEmpty
        unreachableNodes = nodes
        if nodes.isEmpty {
            dialGeneration += 1
            dialTask?.cancel()
            dialTask = nil
            dialStatus = nil
            return
        }
        guard began || manual else { return }
        dialGeneration += 1
        let generation = dialGeneration
        dialTask?.cancel()
        dialTask = Task { [weak self, service] in
            let status = try? await service.connectStatus()
            guard let self, generation == self.dialGeneration else { return }
            self.dialStatus = status
        }
    }

    /// Wait for the read of the dial (tests).
    func dialReadFinished() async { await dialTask?.value }

    /// The route of the questions of each vault, for Settings > Devices: "via your Mac" for a team
    /// on a node, else "via Apassy Connect" or "via your own server". Only the vaults with a
    /// questions team.
    var questionRoutes: [QuestionRoute] {
        let entries = vault?.vaults ?? []
        return contexts.filter { $0.status.enabled && !$0.status.removed && !$0.status.relayEnded }.map { context in
            QuestionRoute(vault: context, route: DeviceRoute.of(context.status, vaultID: context.vaultID, entries: entries))
        }
    }

    /// Whether the hosted relay ended the questions of a vault of the list (410 `free_connect_ended`
    /// or `hosted_retired`, plan s7 R3): Settings > Devices shows the calm state of
    /// `RelayEndedNotice` in the place of its route. The core calls that team no more.
    var relayEnded: Bool {
        phase == .ready && contexts.contains { $0.status.enabled && !$0.status.removed && $0.status.relayEnded }
    }

    /// The vaults among `contexts` whose node does not answer, with the node's name of their entry.
    private func unreachable(in contexts: [QuestionsVault]) -> [UnreachableNode] {
        let entries = vault?.vaults ?? []
        return contexts.filter(isUnreachableNode).map { context in
            UnreachableNode(
                id: context.vaultID, vaultName: context.vaultName,
                nodeName: DeviceRoute.nodeName(of: context.status, entries: entries))
        }
    }

    /// The whole list failed with no answer of the relay: when every vault that it reads is on a
    /// node, the nodes do not answer (Tailscale is off on this iPhone). Nil otherwise.
    private func unreachableNodesOnly(after error: any Error) -> [UnreachableNode]? {
        guard (error as? VaultError)?.code == .relayUnreachable else { return nil }
        let known: [QuestionsVault]
        if !vaults.isEmpty {
            known = vaults.filter { $0.status.enabled && !$0.status.removed }
        } else if let entry = vault?.vault, entry.isNode {
            // The first read, or an older core: the selected vault syncs through its node.
            known = [QuestionsVault(
                vaultID: entry.id, vaultName: entry.name,
                status: QuestionsStatus(enabled: true, node: NodeInfo(origin: entry.relayURL ?? "", name: entry.nodeName)))]
        } else {
            return nil
        }
        guard !known.isEmpty, known.allSatisfy({ $0.status.node != nil }) else { return nil }
        let failed = known.map { context -> QuestionsVault in
            var failed = context
            failed.error = VaultError.Code.relayUnreachable.rawValue
            return failed
        }
        return unreachable(in: failed)
    }

    /// ADR 0028 stage 1: the vaults whose requests do not come through the relay to this iPhone
    /// (Requests shows one quiet line for each): the selected vault while it is open without a
    /// questions team, and the vaults that said so when they opened in this launch.
    var wifiOnlyVaultNames: [String] {
        guard let vault, phase == .off || phase == .ready else { return [] }
        let selected = vault.vault?.id
        let selectedOff = selected != nil && !status.enabled
            && !vaults.contains { $0.vaultID == selected && $0.status.enabled }
        return Decisions.wifiOnlyVaults(
            entries: vault.vaults.map { (id: $0.id, name: $0.name) }, selected: selected,
            selectedOff: selectedOff, withoutQuestions: withoutQuestions)
    }

    /// The line of `wifiOnlyVaultNames`. Two vaults can have one name: only when both belong to the
    /// Apassy Connect account does the line leave out the other routes.
    func wifiOnlyLine(vault name: String) -> String {
        let named = (vault?.vaults ?? []).filter { $0.name == name }
        return Decisions.wifiOnlyLine(vault: name, managed: !named.isEmpty && named.allSatisfy(\.isConnect))
    }

    /// The vault of `question`, with this iPhone's row in its team.
    func vault(of question: RemoteQuestion) -> QuestionsVault? {
        guard let id = question.vaultID else { return vaults.isEmpty ? contexts.first : nil }
        return vaults.first { $0.vaultID == id }
    }

    /// The code of the last failed call on the way of `question`: the queue of its Mac, or the team of
    /// its vault. Another Mac that is away never blocks it. A queue that the core does not list any
    /// more has no way.
    private func routeError(_ question: RemoteQuestion) -> String? {
        guard let team = question.queueTeam else { return vault(of: question)?.error }
        guard let mac = vault(of: question)?.macs?.first(where: { $0.teamID == team }) else {
            return VaultError.Code.notRouted.rawValue
        }
        return mac.error
    }

    /// The answer key that the row of this iPhone holds in the questions team `team` of `vaultID`,
    /// when the list knows it. Nil when the team is not the vault's: no other team's key answers.
    func registeredAnswerKey(vaultID: String, team: String) -> Data? {
        contexts.first { ($0.vaultID == vaultID || vaults.isEmpty) && $0.status.teamID == team }?.status.answerKey
    }

    /// The questions that wait for an answer now.
    var waiting: [RemoteQuestion] {
        let at = Int64(now().timeIntervalSince1970)
        return questions.filter { $0.state == .open && $0.settle == nil && $0.answered == nil && $0.expiresAt > at }
    }

    var waitingCount: Int { waiting.count }

    // MARK: The list

    /// Read the list. For each vault with a questions team, check the answer key of this iPhone in
    /// its row, then bring the push token to the teams that do not have it, or take it away.
    /// `manual`: the owner asked for it.
    func refresh(manual: Bool = false) async {
        listGeneration += 1
        let request = listGeneration
        isRefreshing = true
        defer { if request == listGeneration { isRefreshing = false } }
        let generation = openGeneration
        do {
            let list = try await service.questionsList()
            // A lock while the list was read: its questions must not show again.
            guard generation == openGeneration, request == listGeneration else { return }
            status = list.status
            statusIsRead = true
            statusVaultID = vault?.vault?.id
            readSaysRemoved = false
            vaults = list.vaults ?? []
            listsEveryVault = list.vaults != nil
            for question in list.questions where question.settle != nil {
                scopedDeliveries[question.requestIdentity] = nil
                sentAt[question.requestIdentity] = nil
            }
            await access.refresh()
            await credentials.refresh()
            await declarations.refresh()
            guard generation == openGeneration, request == listGeneration else { return }
            let cards = access.requests.map { RequestKey(vaultID: $0.vault_id, qid: $0.card.qid, teamID: $0.card.team_id) }
                + credentials.requests.map { RequestKey(vaultID: $0.vault_id, qid: $0.card.qid, teamID: $0.card.team_id) }
                + declarations.requests.map { RequestKey(vaultID: $0.vault_id, qid: $0.card.qid, teamID: $0.card.team_id) }
            // Another Mac of the vault can have a question with the qid of a card.
            questions = list.questions.filter { question in
                !cards.contains {
                    $0.vaultID == (question.vaultID ?? "") && $0.qid == question.qid
                        && (question.teamID == nil || question.teamID == $0.teamID)
                }
            }.map { question in
                var current = question
                if current.settle == nil, case .sent(let answer) = scopedDeliveries[current.requestIdentity] {
                    current.answered = answer
                }
                return current
            }
            // Retain only readable scopes. A disappeared core cache entry is not confirmation.
            let opened = Set(vaults.map(\.vaultID))
            receiptQuestions = receiptQuestions.compactMap { held in
                if let id = held.vaultID, !opened.contains(id) { return nil }
                return questions.first { $0.requestIdentity == held.requestIdentity } ?? held
            }
            lastUpdated = now()
            refreshError = nil
            setUnreachable(unreachable(in: vaults), manual: manual)
            updateLockedVaults()
            let enabled = contexts.contains { $0.status.enabled }
            phase = enabled ? .ready : .off
            setRequestsVisible(requestsVisible)
            if enabled { await checkAnswerKeys() }
            guard generation == openGeneration, request == listGeneration else { return }
            await updatePushToken()
            guard generation == openGeneration, request == listGeneration else { return }
            scheduleAlertReconciliation()
            onRead?()
            await refreshHistory()
        } catch let error as VaultError where error.code == .locked {
            guard generation == openGeneration, request == listGeneration else { return }
            // Nothing can be answered while the vault is locked: say so, never an empty list.
            showLocked()
        } catch {
            guard generation == openGeneration, request == listGeneration else { return }
            refreshError = error.localizedDescription
            statusIsRead = false
            readSaysRemoved = (error as? VaultError)?.code == .removed
            if let nodes = unreachableNodesOnly(after: error) {
                // No route reaches the nodes: one quiet line, no card and no notice. The answers
                // wait for the next read (`refreshError`).
                setUnreachable(nodes, manual: manual)
                phase = .ready
            } else if case .ready = phase {
                notice = error.localizedDescription
            } else {
                phase = .failed(error.localizedDescription)
            }
        }
    }

    private var canReconcileAlerts: Bool {
        guard phase == .ready, listsEveryVault, lockedVaults.isEmpty, waiting.isEmpty,
            !questions.contains(where: needsConfirmation)
        else { return false }
        return !scopedDeliveries.contains { identity, delivery in
            if case .sent = delivery { return !questions.contains { $0.requestIdentity == identity && $0.settle != nil } }
            return false
        }
    }

    /// OS notification services are optional housekeeping. An unresponsive notification daemon
    /// must never delay reading a vault's connection state or requests. Only one cleanup runs at
    /// once; it snapshots delivered IDs, then validates a fresh list before removing those IDs.
    private func scheduleAlertReconciliation() {
        guard alertReconciliationTask == nil, canReconcileAlerts, let push else { return }
        let generation = openGeneration
        alertReconciliationTask = Task { [weak self] in
            let delivered = await push.deliveredRequestIdentifiers()
            guard let self else { return }
            defer { self.alertReconciliationTask = nil }
            guard !delivered.isEmpty, generation == self.openGeneration, self.canReconcileAlerts else { return }
            do {
                let list = try await self.service.questionsList()
                guard generation == self.openGeneration, self.canReconcileAlerts,
                    let contexts = list.vaults
                else { return }
                let opened = Set(contexts.map(\.vaultID))
                let hidden = (self.vault?.vaults ?? []).contains {
                    self.isQuestionVault($0) && !opened.contains($0.id)
                }
                let at = Int64(self.now().timeIntervalSince1970)
                let unresolved = list.questions.contains {
                    $0.settle == nil && ($0.answered != nil || ($0.state == .open && $0.expiresAt > at))
                }
                guard !hidden, !unresolved else { return }
                push.removeDeliveredRequests(identifiers: delivered)
            } catch {
                // Retain alerts when fresh validation fails. A later normal refresh retries.
            }
        }
    }

    /// Wait for optional delivered-alert housekeeping in synthetic tests; app flows never wait.
    func alertReconciliationFinished() async { await alertReconciliationTask?.value }

    private func scheduleNotificationStatusRefresh() {
        guard notificationStatusTask == nil else { return }
        notificationStatusTask = Task { [weak self] in
            guard let self else { return }
            defer { self.notificationStatusTask = nil }
            await self.refreshNotificationStatus()
        }
    }

    /// Read the list, then wait for changes with the long poll while the task runs.
    func watch() async {
        scheduleNotificationStatusRefresh()
        await refresh()
        askForTokenOnce()
        var pause = retryInterval
        while !Task.isCancelled {
            guard phase == .ready else {
                // A locked vault opens soon after the owner returns: look again shortly.
                try? await watchSleep(phase == .locked ? retryInterval : .seconds(30))
                await refresh()
                askForTokenOnce()
                continue
            }
            do {
                let started = watchNow()
                if try await service.questionsWait(timeout: 25) {
                    pause = retryInterval
                    await refresh()
                } else if watchNow() - started < Self.quickWait {
                    // Nothing to wait on (this iPhone was removed from every team, or an older
                    // core): never ask again at once.
                    try? await watchSleep(pause)
                    pause = min(pause * 2, Self.maxWaitPause)
                } else {
                    pause = retryInterval
                }
            } catch {
                if Task.isCancelled { return }
                try? await watchSleep(retryInterval)
                await refresh()
            }
        }
    }

    /// Each launch with notifications on asks iOS for the token again (contract section 10.8),
    /// once a vault is open, so the token can reach the relay.
    private func askForTokenOnce() {
        guard phase == .ready, !askedForToken else { return }
        askedForToken = true
        registerPushesIfOn()
    }

    /// The answer key of this iPhone in the row of each vault, in one notice. With two vaults or
    /// more, each line names its vault.
    private func checkAnswerKeys() async {
        var problems: [String] = []
        for context in contexts where context.status.enabled {
            guard let problem = await checkAnswerKey(context) else { continue }
            problems.append(namesVaults ? "\(context.vaultName): \(problem)" : problem)
        }
        notice = problems.isEmpty ? nil : problems.joined(separator: "\n")
    }

    /// The Mac that confirmed this iPhone wrote the row, so this only checks that the row is there
    /// with the key of its team. The core writes nothing, and it checks the selected vault only.
    private func checkAnswerKey(_ context: QuestionsVault) async -> String? {
        let row = context.status
        if row.removed {
            return "This device was removed from questions. To answer again, connect it again with a new link from a Mac."
        }
        guard row.registered else {
            return "Waiting for the Mac that confirmed this iPhone: its vault must sync to this iPhone before it can answer."
        }
        guard let signer = signers.signer(team: row.teamID, registered: row.answerKey) else {
            return Self.noKeyText
        }
        do {
            let key = try signer.publicKey()
            if row.answerKey == key { return nil }
            guard !listsEveryVault || row.teamID == status.teamID else {
                return row.answerKey == nil ? nil : Self.keyChangedText
            }
            _ = try await service.answerKeyRegister(publicKey: key)
            setAnswerKey(key, team: row.teamID)
            return nil
        } catch let error as CompanionKeyError {
            return "To answer here, Apassy needs Face ID on this iPhone. \(error.localizedDescription)"
        } catch let error as VaultError {
            return error.message
        } catch {
            return error.localizedDescription
        }
    }

    private func setAnswerKey(_ key: Data, team: String?) {
        if status.teamID == team { status.answerKey = key }
        for at in vaults.indices where vaults[at].status.teamID == team { vaults[at].status.answerKey = key }
    }

    static let noKeyText =
        "This iPhone has no answer key for this vault. On a Mac, remove this iPhone in Settings › Devices, then connect it again."
    static let keyChangedText =
        "The answer key of this iPhone changed. On a Mac, remove this iPhone in Settings › Devices, then connect it again."

    // MARK: Answers

    /// The text of the Face ID prompt (contract section 5.3): the agent with control characters and
    /// `"` removed, at most 40 characters, and the answer.
    static func faceIDReason(agent: String, answer: String) -> String {
        let cleaned = String(
            String.UnicodeScalarView(
                agent.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && $0 != "\"" }))
        let name = String(cleaned.prefix(40))
        return "answer a question of agent \"\(name)\": \(answer)"
    }

    /// Send `choice` for `question`. An answer that gives authority asks for Face ID first; the
    /// others go at once. A network failure sends the same signed answer again while it is young.
    func send(_ choice: AnswerBar.Choice, for question: RemoteQuestion) async {
        // The row of this iPhone in the team of the question's vault: its key signs. A question
        // of a vault whose questions are not open now never goes out with another vault's key.
        if question.vaultID != nil, vault(of: question) == nil {
            scopedDeliveries[question.requestIdentity] = .failed(Self.notOpenText(question.vaultName))
            return
        }
        guard isCurrentUnanswered(question), scopedDeliveries[question.requestIdentity] != .sending,
            let card = question.card, let offered = Self.offeredChoice(choice.answer, card: card) else { return }
        await deliver(choice.answer, for: question,
            reason: Self.faceIDReason(agent: card.run.agent, answer: offered.label),
            everyTime: Self.asksEveryTime(card))
    }

    /// A production request asks for Face ID at each answer that gives authority, whatever the
    /// time of Settings › Security › Ask for Face ID (IOS-07). An item that is production only by
    /// default counts: "Allow as dev" makes the bouncer less careful with it.
    static func asksEveryTime(_ card: QuestionCard) -> Bool {
        card.question.production || card.question.items.contains { $0.production || $0.unconfirmed }
    }

    /// The warning line of a connect request: the owner allows only the request whose code the
    /// browser page shows. A client id is public, so a request that someone else started can show
    /// the same client name with another code.
    static func connectCodeWarning(code: String) -> String {
        "Allow only if the page in your browser shows this code: \(code)."
    }

    /// The text of the Face ID prompt of a connect request: the client, where the code goes back
    /// ("localhost" for a program on a computer), and the Mac, with control characters and `"`
    /// removed, at most 40 characters each. A card of a Mac before 0.5.16 has no host.
    static func connectFaceIDReason(client: String, mac: String, host: String? = nil, local: Bool = false)
        -> String
    {
        let clean = { (text: String) -> String in
            String(String(String.UnicodeScalarView(
                text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) && $0 != "\"" }))
                .prefix(40))
        }
        guard let host else { return "allow \"\(clean(client))\" to connect to \(clean(mac))" }
        let back = local ? "localhost" : clean(host)
        return "allow \"\(clean(client))\", which returns to \(back), to connect to \(clean(mac))"
    }

    /// Answer a connect request (card v2 `kind = connect`): Allow asks for Face ID for this answer,
    /// as "Allow once" of a run; Deny goes at once. Only the settle of the Mac says what happened.
    func answerConnect(allow: Bool, for question: RemoteQuestion) async {
        if question.vaultID != nil, vault(of: question) == nil {
            scopedDeliveries[question.requestIdentity] = .failed(Self.notOpenText(question.vaultName))
            return
        }
        guard isCurrentUnanswered(question), scopedDeliveries[question.requestIdentity] != .sending,
            let connect = question.connect else { return }
        await deliver(RemoteAnswer(kind: allow ? .allowConnect : .deny), for: question,
            reason: Self.connectFaceIDReason(
                client: connect.clientName, mac: connect.macName, host: connect.redirectHost,
                local: connect.localRedirect))
    }

    /// Whether Deny and Allow of the connect request `question` can be used at `now`.
    func canAnswerConnect(_ question: RemoteQuestion, now: Date) -> Bool {
        let blocked: Bool
        switch delivery(for: question) {
        case .sending, .sent: blocked = true
        case .failed, nil: blocked = false
        }
        return question.connect != nil && !blocked && isCurrentUnanswered(question)
            && question.expiresAt > Int64(now.timeIntervalSince1970)
    }

    /// Prepare, sign (Face ID for an answer that gives authority, with `reason`), and post
    /// `answer` for `question`; the caller checked that the question offers it.
    private func deliver(
        _ answer: RemoteAnswer, for question: RemoteQuestion, reason: String, everyTime: Bool = false
    ) async {
        let generation = openGeneration
        if case .sent = scopedDeliveries[question.requestIdentity] { return }
        scopedDeliveries[question.requestIdentity] = .sending
        holdReceipt(question)
        // Validate the exact displayed snapshot against the service before preparing any answer.
        await refresh()
        guard generation == openGeneration else { return }
        guard !isRefreshing, isCurrentUnanswered(question) else {
            scopedDeliveries[question.requestIdentity] = .failed(
                refreshError ?? "Request changed. Review the updated request before answering.")
            return
        }
        let row = vault(of: question)?.status ?? status
        do {
            let prepared = try await service.questionAnswerString(
                qid: question.qid, answer: answer, vaultID: question.vaultID, teamID: question.teamID)
            guard generation == openGeneration, isCurrentUnanswered(question),
                prepared.needsFaceID == answer.needsFaceID else {
                throw VaultError(.invalidInput, "Request changed. Review the updated request before answering.")
            }
            var signature: Data?
            if prepared.needsFaceID {
                guard let signer = signers.signer(team: row.teamID, registered: row.answerKey) else {
                    throw VaultError(.notRegistered, Self.noKeyText)
                }
                signature = try await signer.sign(
                    Data(prepared.answerString.utf8), reason: reason, everyTime: everyTime)
            }
            guard generation == openGeneration else { return }
            if prepared.needsFaceID { await refresh() }
            guard generation == openGeneration, !isRefreshing, isCurrentUnanswered(question),
                vault(of: question)?.status == row else {
                throw VaultError(.invalidInput, "Request changed. Review the updated request before answering.")
            }
            let sent = try await post(question, answer, prepared, signature, generation: generation)
            // A lock can complete while transport is in flight. Never restore decrypted state.
            guard generation == openGeneration else { return }
            scopedDeliveries[question.requestIdentity] = .sent(sent.kind)
            sentAt[question.requestIdentity] = now()
            if let at = questions.firstIndex(where: { $0.requestIdentity == question.requestIdentity }) { questions[at].answered = sent.kind }
        } catch CompanionKeyError.cancelled {
            guard generation == openGeneration else { return }
            scopedDeliveries[question.requestIdentity] = nil
            dismissReceipt(for: question)
        } catch CompanionKeyError.biometryChanged {
            guard generation == openGeneration else { return }
            scopedDeliveries[question.requestIdentity] = .failed(
                "Face ID changed on this iPhone, so Apassy made a new answer key. On a Mac, remove this iPhone in Settings › Devices, then connect it again. Answer on the Mac for now.")
            // A new key for this team only: the rows of the other vaults keep theirs.
            _ = try? signers.renew(team: row.teamID)
        } catch let error as VaultError {
            guard generation == openGeneration else { return }
            scopedDeliveries[question.requestIdentity] = .failed(Self.message(for: error, asker: question.askerName))
        } catch {
            guard generation == openGeneration else { return }
            scopedDeliveries[question.requestIdentity] = .failed(error.localizedDescription)
        }
        await refresh()
    }

    /// Post, and post again after a network failure while the time of the answer is younger than
    /// 55 s (contract section 13, step 4).
    private func post(
        _ question: RemoteQuestion, _ answer: RemoteAnswer, _ prepared: PreparedAnswer, _ signature: Data?, generation: Int
    ) async throws -> SentAnswer {
        var attempted = false
        // The row and the team of this iPhone. The errors of the way are in `isCurrentRetry`: another
        // Mac that goes away must not stop this answer.
        let originalStatus = vault(of: question)?.status
        while true {
            guard generation == openGeneration, !Task.isCancelled,
                vault(of: question)?.status == originalStatus,
                isCurrentRetry(question, answer: answer, allowOwnAttempt: attempted) else {
                throw VaultError(.invalidInput, "Request changed. Review the updated request before answering.")
            }
            do {
                attempted = true
                return try await service.questionAnswer(
                    qid: question.qid, answer: answer, time: prepared.time, signature: signature,
                    vaultID: question.vaultID, teamID: question.teamID)
            } catch let error as VaultError
                where error.code == .relayUnreachable
                && Int64(now().timeIntervalSince1970) - prepared.time < 55 && !Task.isCancelled
            {
                try await Task.sleep(for: retryInterval)
            }
        }
    }

    func delivery(for question: RemoteQuestion) -> Delivery? {
        scopedDeliveries[question.requestIdentity]
    }

    private func holdReceipt(_ question: RemoteQuestion) {
        guard !receiptQuestions.contains(where: { $0.requestIdentity == question.requestIdentity }) else { return }
        receiptQuestions.append(question)
    }

    func dismissReceipt(for question: RemoteQuestion) {
        guard delivery(for: question) != .sending else { return }
        if outcome(for: question) != nil { closedReceipts.insert(question.requestIdentity) }
        receiptQuestions.removeAll { $0.requestIdentity == question.requestIdentity }
    }

    /// Only an immutable snapshot from the latest successful list may be answered.
    private func isCurrentUnanswered(_ question: RemoteQuestion) -> Bool {
        guard phase == .ready, refreshError == nil, question.problem == nil,
            routeError(question) == nil,
            question.state == .open, question.answered == nil, question.settle == nil,
            question.expiresAt > Int64(now().timeIntervalSince1970),
            let live = questions.first(where: { $0.requestIdentity == question.requestIdentity }) else { return false }
        return live == question
    }

    /// Only this invocation may retry its already prepared payload after a failed POST.
    /// A journal-restored attempt can set `answered` during an otherwise unchanged refresh.
    private func isCurrentRetry(_ question: RemoteQuestion, answer: RemoteAnswer, allowOwnAttempt: Bool) -> Bool {
        if isCurrentUnanswered(question) { return true }
        guard allowOwnAttempt, scopedDeliveries[question.requestIdentity] == .sending,
            phase == .ready, refreshError == nil, routeError(question) == nil,
            question.expiresAt > Int64(now().timeIntervalSince1970),
            var current = questions.first(where: { $0.requestIdentity == question.requestIdentity }),
            current.answered == answer.kind else { return false }
        current.answered = nil
        return current == question
    }

    private static func offeredChoice(_ answer: RemoteAnswer, card: QuestionCard) -> AnswerBar.Choice? {
        let bar = AnswerBar.make(for: card)
        if answer.kind == .denyWithComment {
            guard answer.comment != nil, answer.itemID == nil, answer.environment == nil else { return nil }
            return AnswerBar.Choice(answer: answer, label: "Dismiss with comment", destructive: true)
        }
        return ([bar.deny] + [bar.secondaryApproval, bar.primary].compactMap { $0 } + bar.menu)
            .first { $0.answer == answer }
    }

    func listActions(for question: RemoteQuestion, now: Date) -> RequestListActions {
        let blocked: Bool
        switch delivery(for: question) {
        case .sending, .sent: blocked = true
        case .failed, nil: blocked = false
        }
        let current = isCurrentUnanswered(question) && !blocked
            && question.expiresAt > Int64(now.timeIntervalSince1970)
        return RequestListActions.make(for: question, current: current)
    }

    static func notOpenText(_ vaultName: String?) -> String {
        let name = vaultName.map { $0.isEmpty ? "Its vault" : $0 } ?? "Its vault"
        return "\(name) is locked on this iPhone. Unlock it in Requests, then answer."
    }

    static func message(for error: VaultError, asker: String) -> String {
        switch error.code {
        case .removed: "This device was removed from questions."
        case .alreadyAnswered: "Already answered."
        case .expired: "Expired."
        case .notRouted: "This device cannot answer this question."
        case .staleAnswer: "This answer is too old to send. Answer again."
        default: error.message
        }
    }

    /// The line under a question that this iPhone answered.
    func deliveryText(for question: RemoteQuestion) -> String? {
        if let settle = question.settle {
            if settle.outcome == "replaced" { return "The request changed. A new question follows." }
            if settle.outcome == "timed_out" { return "Expired" }
            if let name = settle.deviceName { return "Confirmed on \(name)" }
            return "Ended on \(question.askerName)"
        }
        switch scopedDeliveries[question.requestIdentity] {
        case .sending: return "Sending…"
        case .sent(let answer): return receiptText(answer, for: question)
        case .failed(let message): return message
        case nil:
            if let answer = question.answered { return Self.unconfirmedText(answer, mac: question.askerName) }
            if question.state == .expired { return "Expired" }
            return question.problem
        }
    }

    /// What takes the place of the answer bar: how the question ended, the answer this iPhone
    /// sent, or its expiry. Nil while the owner can answer.
    func outcome(for question: RemoteQuestion) -> QuestionOutcome? {
        if let settle = question.settle {
            let place = settle.deviceName.map { " on \($0)" } ?? ""
            switch settle.outcome {
            case "approved": return QuestionOutcome(text: "Allowed\(place)", tone: .allowed)
            case "denied": return QuestionOutcome(text: "Denied\(place)", tone: .denied)
            case "timed_out": return QuestionOutcome(text: "Expired", tone: .neutral)
            case "replaced":
                return QuestionOutcome(text: "The request changed. A new question follows.", tone: .neutral)
            default: return QuestionOutcome(text: "Ended on \(question.askerName)", tone: .neutral)
            }
        }
        if case .sent(let answer) = scopedDeliveries[question.requestIdentity] {
            return QuestionOutcome(text: receiptText(answer, for: question), tone: .neutral)
        }
        if let answer = question.answered {
            return QuestionOutcome(text: Self.unconfirmedText(answer, mac: question.askerName), tone: .neutral)
        }
        if question.state != .open || question.expiresAt <= Int64(now().timeIntervalSince1970) {
            return QuestionOutcome(text: "Expired", tone: .neutral)
        }
        return nil
    }

    /// The answer of this iPhone, in words. It never says that the command ran.
    static func answerText(_ answer: AnswerKind) -> String {
        switch answer {
        case .approve, .approveOnce: "Allowed once"
        case .approveAsDevelopment: "Allowed as development"
        case .approveAsProduction: "Allowed as production"
        case .allowConnect: "Allowed"
        case .deny: "Denied"
        case .denyWithComment: "Denied with comment"
        default: "Answer sent"
        }
    }

    static func sentText(_ answer: AnswerKind, mac: String) -> String {
        "\(answerText(answer)) · Waiting for \(mac) to confirm"
    }

    /// The choice, not an outcome: an answer that the core remembers can be one that never arrived.
    static func unconfirmedText(_ answer: AnswerKind, mac: String) -> String {
        let choice: String? =
            switch answer {
            case .approve, .approveOnce: "Allow once"
            case .approveAsDevelopment: "Allow as dev"
            case .approveAsProduction: "Allow as prod"
            case .allowConnect: "Allow"
            case .deny: "Deny"
            case .denyWithComment: "Deny with comment"
            default: nil
            }
        return ["Not confirmed.", choice.map { "You chose: \($0)." }, "Check on \(mac)."]
            .compactMap(\.self).joined(separator: " ")
    }

    private func receiptText(_ answer: AnswerKind, for question: RemoteQuestion) -> String {
        if question.expiresAt <= Int64(now().timeIntervalSince1970)
            || sentAt[question.requestIdentity].map({ now().timeIntervalSince($0) >= 60 }) == true
        {
            return Self.unconfirmedText(answer, mac: question.askerName)
        }
        return Self.sentText(answer, mac: question.askerName)
    }

    func needsConfirmation(for question: RemoteQuestion) -> Bool {
        guard question.settle == nil else { return false }
        if case .sent = scopedDeliveries[question.requestIdentity] { return true }
        return question.answered != nil
    }

    // MARK: Phone-observed encrypted history

    /// The core owns encryption, retention and vault authorization. No plaintext cache is kept.
    func refreshHistory() async {
        guard phase == .ready || phase == .off else { return }
        historyGeneration += 1
        let request = historyGeneration
        let generation = openGeneration
        historyLoading = true
        defer { if request == historyGeneration { historyLoading = false } }
        do {
            let snapshot = try await service.requestHistory()
            guard request == historyGeneration, generation == openGeneration,
                phase != .locked else { return }
            historyVaults = snapshot.vaults
            historyError = nil
        } catch {
            guard request == historyGeneration, generation == openGeneration else { return }
            historyError = error.localizedDescription
        }
    }

    /// What History shows for `vault`. A vault that opened without a questions team has no context,
    /// so the core calls it locked; it is off, as an open selected vault without a team is.
    func historyAvailability(_ vault: RequestHistoryVault) -> RequestHistoryAvailability {
        vault.availability == .locked && withoutQuestions.contains(vault.vaultID) ? .off : vault.availability
    }

    /// The vaults whose history can be cleared now: not while a read runs.
    var clearableHistoryVaults: [RequestHistoryVault] { historyLoading ? [] : historyMenuVaults }

    /// The vaults that the menu offers to clear: read, with a row, and without an answer that can still
    /// count. They stay during a new read: a change of an open menu drops the touch of the owner. The
    /// confirmation asks `clearableHistoryVaults` again.
    var historyMenuVaults: [RequestHistoryVault] {
        guard historyError == nil else { return [] }
        let at = Int64(now().timeIntervalSince1970)
        return historyVaults.filter { vault in
            vault.availability == .available && !vault.entries.isEmpty
                && !vault.entries.contains { $0.attemptedAt != nil && $0.outcome == nil && $0.expiresAt > at }
        }
    }

    /// Deletes only this vault's phone-observed metadata; it never sends a request answer.
    func clearLocalHistory(vaultID: String) async {
        guard historyVaults.contains(where: { $0.vaultID == vaultID && $0.availability != .locked }) else { return }
        let generation = openGeneration
        historyGeneration += 1
        historyLoading = false
        do {
            try await service.clearRequestHistory(vaultID: vaultID)
            await access.refresh()
            guard generation == openGeneration else { return }
            await refreshHistory()
        } catch {
            guard generation == openGeneration else { return }
            historyError = error.localizedDescription
        }
    }

    // MARK: Opening a notification

    /// The private payload has no request or vault identifier. Refresh Requests, never guess
    /// which question it announced and never start an unlock from this generic notification.
    func notificationOpened() {
        focusPending = true
        focusRequests += 1
    }

    /// Consume the notification open. Kept as a list refresh API for existing callers; it never
    /// returns a detail target, even if a newer unrelated question arrived meanwhile.
    func takeFocus(stillFree: () -> Bool) async -> String? {
        guard focusPending else { return nil }
        focusPending = false
        await refresh()
        _ = stillFree()
        return nil
    }

    func unlockPromptClosed() { unlockPrompt = nil }

    /// Whether the owner must still answer `question`. A question that this iPhone answers now, or
    /// answered, waits for the Mac.
    func isWaiting(_ question: RemoteQuestion, at date: Date) -> Bool {
        switch delivery(for: question) {
        case .sending, .sent: return false
        case .failed, nil:
            return question.state == .open && question.settle == nil && question.answered == nil
                && question.expiresAt > Int64(date.timeIntervalSince1970)
        }
    }

    /// Only an active, unlocked Requests list can replace a foreground banner. A detail or sheet
    /// does not stand in for the list, because the generic payload may concern another request.
    func setRequestsVisible(_ visible: Bool) {
        requestsVisible = visible
        updateRequestsVisibility()
    }

    /// True only for the selected Requests tab after every parent sheet finished dismissal.
    /// A parent sheet may cover a still-mounted list, so onAppear/onDisappear alone is insufficient.
    func setRequestsPresented(_ presented: Bool) {
        requestsPresented = presented
        updateRequestsVisibility()
    }

    private func updateRequestsVisibility() {
        push?.setRequestsVisible(
            requestsPresented && requestsVisible && phase == .ready && listsEveryVault && lockedVaults.isEmpty)
    }

    // MARK: The other vaults

    /// Follow the vault model of this iPhone: its opens, its locks, and the passphrases of its
    /// vaults behind Face ID.
    func follow(_ vault: VaultModel) {
        self.vault = vault
        vault.questions = self
    }

    /// Whether the questions of `vaultID` can open with Face ID: "Unlock with Face ID" is on for
    /// it, and its passphrase is stored. Never prompts.
    func canUseFaceID(_ vaultID: String) -> Bool {
        guard let vault, vault.gate.biometry != .none, vault.settings.faceIDUnlock(vaultID: vaultID) else {
            return false
        }
        return vault.passphraseStore.hasPassphrase(vaultID: vaultID)
    }

    /// The vaults other than `selected` whose questions open with Face ID: a questions team, and
    /// the passphrase stored behind Face ID. A lock leaves no context, so before an unlock each
    /// one counts; the Face ID of the unlock reads their passphrases too.
    func faceIDVaults(excluding selected: String?) -> [VaultEntry] {
        guard let vault else { return [] }
        let open = Set(vaults.map(\.vaultID))
        return vault.vaults.filter {
            $0.id != selected && isQuestionVault($0) && !open.contains($0.id) && canUseFaceID($0.id)
        }
    }

    private func isQuestionVault(_ entry: VaultEntry) -> Bool {
        guard !withoutQuestions.contains(entry.id) else { return false }
        if entry.teamID != nil { return true }
        return (defaults.stringArray(forKey: Self.questionVaultsKey) ?? []).contains(entry.id)
    }

    /// Remember the vaults of the list that have a questions team, and list the locked ones. The
    /// selected vault is never one: the lock screen opens it, and its sheet would keep a
    /// passphrase that the core did not check against it.
    private func updateLockedVaults() {
        guard listsEveryVault, let vault else {
            lockedVaults = []
            return
        }
        let onPhone = Set(vault.vaults.map(\.id))
        var known = Set(defaults.stringArray(forKey: Self.questionVaultsKey) ?? [])
        for context in vaults where context.status.enabled { known.insert(context.vaultID) }
        known.formIntersection(onPhone)
        defaults.set(known.sorted(), forKey: Self.questionVaultsKey)
        let open = Set(vaults.map(\.vaultID))
        let selected = vault.vault?.id
        lockedVaults = vault.vaults
            .filter { isQuestionVault($0) && !open.contains($0.id) && $0.id != selected }
            .map { LockedVault(id: $0.id, name: $0.name) }
    }

    /// The vault locked (or the core answered `locked`): no question shows, and every other vault
    /// with questions is locked.
    private func showLocked() {
        access.cancel()
        credentials.cancel()
        declarations.cancel()
        openGeneration += 1
        historyGeneration += 1
        historyVaults = []
        historyLoading = false
        historyError = nil
        questions = []
        receiptQuestions = []
        closedReceipts = []
        scopedDeliveries = [:]
        sentAt = [:]
        lastUpdated = nil
        refreshError = nil
        vaults = []
        statusIsRead = false
        readSaysRemoved = false
        setUnreachable([])
        phase = .locked
        push?.setRequestsVisible(false)
        guard let vault else {
            lockedVaults = []
            return
        }
        let selected = vault.vault?.id
        lockedVaults = vault.vaults.filter { isQuestionVault($0) && $0.id != selected }
            .map { LockedVault(id: $0.id, name: $0.name) }
    }

    /// The locked vaults whose questions open with one Face ID (their passphrase is stored, and it
    /// did not fail): one row, "Unlock with Face ID".
    var faceIDLocked: [LockedVault] {
        lockedVaults.filter { canUseFaceID($0.id) && !faceIDFailed.contains($0.id) }
    }

    /// The other locked vaults: a row each, with the passphrase sheet.
    var passphraseLocked: [LockedVault] {
        let stored = Set(faceIDLocked.map(\.id))
        return lockedVaults.filter { !stored.contains($0.id) }
    }

    /// The selected vault opened (an unlock or a resume). The core holds the questions of that
    /// vault only. Face ID is never asked by itself: `reads`, the Face ID of a Face ID unlock that
    /// the owner asked for, reads the passphrases of the others too; else they wait in one row
    /// "Unlock with Face ID" (`unlockFaceIDTapped`).
    func vaultDidOpen(reads: (any PassphraseReads)? = nil) {
        access.cancel()
        credentials.cancel()
        declarations.cancel()
        openGeneration += 1
        let generation = openGeneration
        reopenTask?.cancel()
        reopenTask = Task { [weak self] in
            guard let self else {
                reads?.end()
                return
            }
            await self.refresh()
            guard let reads else { return }
            let targets = self.faceIDLocked
            guard !targets.isEmpty, self.isCurrent(generation) else {
                reads.end()
                return
            }
            await self.reopen(targets, reads: reads, generation: generation)
        }
    }

    /// "Unlock with Face ID" in the row of the locked vaults with a stored passphrase: one Face ID
    /// reads them all.
    func unlockFaceIDTapped() async {
        let targets = faceIDLocked.filter { !opening.contains($0.id) }
        guard !targets.isEmpty else { return }
        await reopen(targets, reads: nil, generation: openGeneration)
    }

    /// The vault locks: the core drops the questions of every vault, and so does the list.
    func vaultDidLock() {
        access.cancel()
        credentials.cancel()
        declarations.cancel()
        openGeneration += 1
        reopenTask?.cancel()
        reopenTask = nil
        opening = []
        unlockPrompt = nil
        showLocked()
    }

    /// The app leaves the screen: work on the other vaults stops, and the passphrase sheet closes
    /// (its field is cleared).
    func vaultWillLeave() {
        access.cancel()
        credentials.cancel()
        declarations.cancel()
        openGeneration += 1
        historyGeneration += 1
        historyVaults = []
        historyLoading = false
        historyError = nil
        receiptQuestions = []
        closedReceipts = []
        questions = []
        scopedDeliveries = [:]
        sentAt = [:]
        lastUpdated = nil
        refreshError = nil
        setUnreachable([])
        phase = .loading
        reopenTask?.cancel()
        reopenTask = nil
        opening = []
        unlockPrompt = nil
    }

    /// Wait for the open of the other vaults (tests).
    func reopenFinished() async {
        await reopenTask?.value
    }

    private func isCurrent(_ generation: Int) -> Bool {
        generation == openGeneration && vault?.isUnlocked == true && vault?.isSuspended == false
            && vault?.isInBackground == false
    }

    struct Reopened: Equatable {
        /// The owner cancelled Face ID.
        var cancelled = false
        /// The vaults that Face ID read, but whose questions did not open.
        var failed: Set<String> = []
        /// The vaults whose questions the core opened: their keys were read again.
        var opened: Set<String> = []
    }

    /// Read the stored passphrase of each of `targets` after one Face ID match (`reads`, or a new
    /// one, whose prompt says `reason` or names the vaults), and give it to the core for its
    /// questions. Each passphrase lives for its call only. A vault that does not open stays locked.
    @discardableResult
    private func reopen(
        _ targets: [LockedVault], reads given: (any PassphraseReads)?, generation: Int, reason: String? = nil
    ) async -> Reopened {
        var result = Reopened()
        guard let vault, isCurrent(generation) else {
            given?.end()
            return result
        }
        let ids = Set(targets.map(\.id))
        opening.formUnion(ids)
        defer { opening.subtract(ids) }
        let reads: any PassphraseReads
        if let given {
            reads = given
        } else {
            do {
                reads = try await vault.passphraseStore.readSession(
                    reason: reason ?? Self.reopenReason(targets.map(\.name)))
            } catch {
                result.cancelled = true
                return result
            }
        }
        defer { reads.end() }
        for target in targets {
            guard isCurrent(generation) else { break }
            do {
                let passphrase = try await reads.read(vaultID: target.id)
                guard isCurrent(generation) else { break }
                let status = try await service.questionsUnlock(vaultID: target.id, passphrase: passphrase)
                if !status.enabled { withoutQuestions.insert(target.id) }
                faceIDFailed.remove(target.id)
                result.opened.insert(target.id)
            } catch let error as VaultError where error.code == .locked && !isCurrent(generation) {
                break  // A lock or a suspend came first.
            } catch {
                faceIDFailed.insert(target.id)
                result.failed.insert(target.id)
            }
        }
        if isCurrent(generation) { await refresh() }
        return result
    }

    // MARK: The keys of another vault, for its agents

    /// Whether the keys of `vaultID`, a vault that is not selected, can be read again with Face ID
    /// for an action on the agents of its Macs: "Unlock with Face ID" is on for it, its passphrase
    /// is stored, and it did not fail. Never prompts.
    func canReadKeys(_ vaultID: String) -> Bool {
        guard let vault, vault.isUnlocked, vaultID != vault.vault?.id else { return false }
        return canUseFaceID(vaultID) && !faceIDFailed.contains(vaultID)
    }

    /// Read the keys of `vaultID` (named `name`) again from its vault: its stored passphrase after
    /// one Face ID that says `reason`, through `questions_unlock`, as "Unlock with Face ID" in
    /// Decisions does. The core decides again which feeds this iPhone can act on. A cancelled Face
    /// ID, or a lock meanwhile, does nothing.
    func readKeys(vaultID: String, name: String, reason: String) async -> AgentKeysRead {
        guard canReadKeys(vaultID) else { return .failed(AgentsText.selectVaultNote(name)) }
        guard !opening.contains(vaultID) else { return .cancelled }
        let result = await reopen(
            [LockedVault(id: vaultID, name: name)], reads: nil, generation: openGeneration, reason: reason)
        if result.opened.contains(vaultID) { return .read }
        if result.failed.contains(vaultID) { return .failed(AgentsText.keysNotRead(name)) }
        return .cancelled
    }

    /// The re-read of the keys for the Agents tab.
    var agentKeys: AgentKeys {
        AgentKeys(
            canRead: { [weak self] vaultID in self?.canReadKeys(vaultID) ?? false },
            read: { [weak self] vaultID, name, reason in
                await self?.readKeys(vaultID: vaultID, name: name, reason: reason) ?? .cancelled
            })
    }

    /// The text of the Face ID prompt for the questions of other vaults: it names each of them.
    static func reopenReason(_ names: [String], unlocking selected: String? = nil) -> String {
        let others = list(names)
        if let selected { return "Unlock \(selected), and the questions of \(others)" }
        return "Unlock the questions of \(others)"
    }

    /// "Work", "Work and Family", "Work, Family, and Home".
    static func list(_ names: [String]) -> String {
        switch names.count {
        case 0: ""
        case 1: names[0]
        case 2: "\(names[0]) and \(names[1])"
        default: names.dropLast().joined(separator: ", ") + ", and " + names[names.count - 1]
        }
    }

    /// Unlock in the row of a locked vault: Face ID when its passphrase is stored (and opened it
    /// before), else the passphrase sheet. A Face ID that does not open it shows the sheet.
    func unlockTapped(_ locked: LockedVault) async {
        guard !opening.contains(locked.id), locked.id != vault?.vault?.id else { return }
        if canUseFaceID(locked.id), !faceIDFailed.contains(locked.id) {
            let result = await reopen([locked], reads: nil, generation: openGeneration)
            if result.cancelled || !lockedVaults.contains(locked) { return }
        }
        unlockPrompt = locked
    }

    /// The passphrase sheet of a locked vault: open its questions without selecting it. Nil when
    /// it opened (the sheet closes), else the message for the sheet. The passphrase goes to the
    /// core and is not kept; it is stored again behind Face ID only to repair "Unlock with Face ID"
    /// after a new enrollment, as the unlock of the vault does.
    func unlockQuestions(_ locked: LockedVault, passphrase: String) async -> String? {
        guard !passphrase.isEmpty else { return "Type the passphrase." }
        guard let vault, vault.isUnlocked else { return "Unlock Apassy first." }
        // The vault on screen opens on the lock screen, never here.
        guard locked.id != vault.vault?.id else { return "Unlock “\(locked.name)” on the lock screen." }
        opening.insert(locked.id)
        defer { opening.remove(locked.id) }
        do {
            let status = try await service.questionsUnlock(vaultID: locked.id, passphrase: passphrase)
            if !status.enabled { withoutQuestions.insert(locked.id) }
        } catch let error as VaultError {
            return error.code == .locked ? "Apassy locked meanwhile. Unlock it, then try again." : error.message
        } catch {
            return error.localizedDescription
        }
        // "Unlock with Face ID" is on, and the stored passphrase is gone or did not open the
        // vault (a new enrollment, or a new passphrase from a Mac): store the one that did.
        if vault.settings.faceIDUnlock(vaultID: locked.id), vault.gate.biometry != .none,
            faceIDFailed.contains(locked.id) || !vault.passphraseStore.hasPassphrase(vaultID: locked.id)
        {
            try? vault.passphraseStore.save(passphrase, vaultID: locked.id)
        }
        faceIDFailed.remove(locked.id)
        await refresh()
        if unlockPrompt == locked { unlockPrompt = nil }
        return nil
    }

    // MARK: Notifications

    /// Re-read system permission after returning from Settings, without asking for permission.
    func refreshNotificationStatus() async {
        let generation = notificationGeneration
        guard let push else {
            notificationStatus = notificationsOn ? .failed("Push notifications are unavailable in this build.") : .off
            return
        }
        let authorization = await push.authorization()
        guard generation == notificationGeneration else { return }
        notificationAuthorization = authorization
        updateNotificationStatus()
    }

    private func updateNotificationStatus() {
        guard notificationsOn else { notificationStatus = .off; return }
        guard let notificationAuthorization else { notificationStatus = .checking; return }
        switch notificationAuthorization {
        case .notDetermined: notificationStatus = .permissionRequired
        case .denied: notificationStatus = .denied
        case .allowed, .quiet:
            if let registrationFailure { notificationStatus = .failed(registrationFailure) }
            // Checked before the token: without a relay vault iOS is never asked for one, and
            // "Waiting for Apple" would blame the wrong side.
            else if phase == .off && lockedVaults.isEmpty { notificationStatus = .noRelayVault }
            else if pushToken == nil { notificationStatus = .registering }
            else if pushTeams.isEmpty || !pushTeams.isSubset(of: tokenTeams) { notificationStatus = .waitingForVault }
            else { notificationStatus = notificationAuthorization == .quiet ? .quiet : .ready }
        }
    }

    var notificationSettingsMessage: String {
        switch notificationStatus {
        case .off: "Notifications are off. Requests still appear while Apassy is open."
        case .checking: "Checking notification settings…"
        case .permissionRequired: "Notification permission has not been granted. Retry to allow notifications."
        case .denied: "Notifications are off for Apassy in iOS Settings. Open Settings to allow them."
        case .noRelayVault where isManaged:
            "Requests are not on for this vault, so nothing can notify you. Turn them on in Settings › Devices and requests."
        case .noRelayVault:
            "No vault on this iPhone sends its requests through the relay, so nothing can notify you. \(ApassyCode.macPlace) Then connect this iPhone. Requests over Wi-Fi never notify."
        case .registering: "Waiting for Apple to register this iPhone. Requests still appear in Apassy."
        case .waitingForVault: "Not connected to notifications yet. Unlock a connected vault to finish registration."
        case .ready: "Registered for notifications. Focus and scheduled delivery may delay alerts."
        case .quiet: "Registered. iOS alerts are limited or delivered quietly. Open Settings to change alerts."
        case .failed(let message): "Notification registration failed. \(message) Requests still appear in Apassy."
        }
    }

    var notificationNeedsSettings: Bool {
        notificationStatus == .denied || notificationStatus == .quiet
    }

    var notificationCanRetry: Bool {
        guard notificationsOn else { return false }
        return switch notificationStatus {
        case .permissionRequired, .registering, .waitingForVault, .failed: true
        default: false
        }
    }

    /// Permission is requested only for an explicit owner action, never at launch or resume.
    func setNotifications(_ on: Bool) async {
        notificationGeneration += 1
        let generation = notificationGeneration
        if on {
            notificationsOn = true
            defaults.set(true, forKey: Self.notificationsKey)
            notificationStatus = .checking
            guard let push else { await refreshNotificationStatus(); return }
            let allowed = await push.requestAuthorization()
            guard generation == notificationGeneration else { return }
            await refreshNotificationStatus()
            guard generation == notificationGeneration else { return }
            guard allowed else {
                notice = "Notifications are off for Apassy in Settings. Requests still appear while Apassy is open."
                return
            }
            registrationFailure = nil
            defaults.removeObject(forKey: Self.pushClearKey)
            defaults.removeObject(forKey: Self.pushClearedKey)
            defaults.removeObject(forKey: Self.pushPendingKey)
            notificationsPending = []
            tokenTeams = []
            pushToken = nil
            push.registerForPushes()
            await updatePushToken()
        } else {
            notificationsOn = false
            defaults.set(false, forKey: Self.notificationsKey)
            push?.unregisterForPushes()
            summaryKeys?.removeAll()
            pushToken = nil
            registrationFailure = nil
            defaults.set(true, forKey: Self.pushClearKey)
            defaults.set([String](), forKey: Self.pushClearedKey)
            tokenTeams = []
            updateNotificationStatus()
            await refresh()
        }
    }

    func retryNotifications() async {
        guard notificationsOn else { return }
        await setNotifications(true)
    }

    /// At launch, ask for a fresh token only when notifications remain permitted by iOS.
    func registerPushesIfOn() {
        guard notificationsOn else { return }
        Task { [weak self] in
            guard let self else { return }
            await self.refreshNotificationStatus()
            guard self.notificationsOn,
                self.notificationAuthorization == .allowed || self.notificationAuthorization == .quiet
            else { return }
            self.push?.registerForPushes()
        }
    }

    func receivePushToken(_ token: Data) async {
        guard notificationsOn else { return }
        if token != pushToken { tokenTeams = [] }
        pushToken = token
        registrationFailure = nil
        await refreshNotificationStatus()
        await updatePushToken()
    }

    /// The teams of the list that can get a token: a questions team, and this iPhone not removed.
    /// The teams that take the push token: not a removed iPhone's, and not one that the hosted relay
    /// ended.
    private var pushTeams: Set<String> {
        Set(
            contexts.filter { $0.status.enabled && !$0.status.removed && !$0.status.relayEnded }
                .compactMap(\.status.teamID))
    }

    private func updatePushToken() async {
        await clearPushToken()
        await sendPushToken()
        await syncSummaryKeys()
        updateNotificationStatus()
    }

    /// Keep the summary key of each questions team for the Notification Service Extension while
    /// notifications are on (push-gateway-v1 section 12); a team that was left loses its key, and
    /// all go when notifications are off. The extension shows the fixed text without a key.
    private func syncSummaryKeys() async {
        guard let summaryKeys else { return }
        guard notificationsOn else {
            summaryKeys.removeAll()
            return
        }
        guard let keys = try? await service.pushSummaryKeys() else { return }
        let teams = contexts.compactMap(\.status.teamID) + contexts.flatMap { ($0.macs ?? []).map(\.teamID) }
        summaryKeys.sync(keys, known: Set(teams))
    }

    /// Send the token to the teams of the list that do not have it in this launch. A core that keeps
    /// every unlocked vault sends it to the team of each at once; an older core to the team of the
    /// selected vault, so the other teams get it when their vault is selected.
    private func sendPushToken() async {
        guard notificationsOn,
            notificationAuthorization == .allowed || notificationAuthorization == .quiet,
            let push, let token = pushToken else { return }
        let teams = pushTeams
        guard !teams.isSubset(of: tokenTeams) else { return }
        do {
            try await service.pushTokenSet(token: token, environment: push.environment)
            tokenTeams.formUnion(teams)
            registrationFailure = nil
        } catch let error as VaultError where error.code == .noQuestions || error.code == .locked {
            // No team yet, or the vault locked: the token goes at the next refresh.
        } catch let error as VaultError where error.code == .relayEnded {
            // The hosted relay ended these teams: no failure to show (Settings > Devices shows the
            // calm state), and no new try in this launch.
            tokenTeams.formUnion(teams)
            registrationFailure = nil
        } catch {
            registrationFailure = error.localizedDescription
        }
    }

    /// After notifications were turned off: take the token away from the teams of the list that
    /// still have it. A team that is not in the list now is remembered until its vault is.
    private func clearPushToken() async {
        guard !notificationsOn, defaults.bool(forKey: Self.pushClearKey) else { return }
        var cleared = Set(defaults.stringArray(forKey: Self.pushClearedKey) ?? [])
        let teams = Set(contexts.filter { $0.status.enabled }.compactMap(\.status.teamID))
        guard !teams.isSubset(of: cleared) else {
            updatePending()
            return
        }
        do {
            let result = try await service.pushTokenClear()
            defaults.set(result.pending, forKey: Self.pushPendingKey)
        } catch let error as VaultError where error.code == .noQuestions || error.code == .removed {
            // Nothing to take away.
        } catch {
            return  // The next refresh tries again.
        }
        cleared.formUnion(teams)
        defaults.set(cleared.sorted(), forKey: Self.pushClearedKey)
        updatePending()
    }

    /// The names of the vaults with a questions team whose team keeps the token.
    private func updatePending() {
        let pending = Set(defaults.stringArray(forKey: Self.pushPendingKey) ?? [])
        notificationsPending =
            notificationsOn
            ? [] : (vault?.vaults ?? []).filter { pending.contains($0.id) && isQuestionVault($0) }.map(\.name)
    }

    /// Local alerts are off; remote token removal waits for these vaults to open.
    var notificationsPendingText: String? {
        notificationsPending.isEmpty
            ? nil : "Alerts are off on this iPhone. \(isManaged ? "Registration" : "Relay registration") remains for: \(notificationsPending.joined(separator: ", ")) until you open them."
    }

    // MARK: Connecting a vault from iCloud Drive

    /// Whether `text` is a device link of a relay or a node (`ApassyCode`).
    static func isLink(_ text: String) -> Bool {
        if case .deviceLink = ApassyCode.classify(text) { return true }
        return false
    }

    /// Whether `text` is a code that a flow takes: a device link, a Connect code, or a companion
    /// link (`ApassyCode`). The core still checks the whole code.
    static func isConnectionCode(_ text: String) -> Bool {
        ApassyCode.classify(text).problem == nil
    }

    /// Classify the scanned or pasted code (`ApassyCode`, the one classifier of every scanner) and
    /// send it to its flow: a device link connects here, a companion link and a Connect code go to
    /// their own flow after the sheet closes, and every other text shows why.
    func startAttach(link: String, pollInterval: Duration = .seconds(2)) async {
        switch attach {
        case nil, .failed: break
        default: return
        }
        attachGeneration += 1
        let generation = attachGeneration
        attachNotice = nil
        let code = ApassyCode.classify(link, now: now())
        let trimmed: String
        switch code {
        case .wifiPairing:
            // A companion code never falls through to the relay.
            let text = link.trimmingCharacters(in: .whitespacesAndNewlines)
            if let problem = onCompanionCode(text) {
                attach = .failed(problem)
            } else {
                attach = .companion
            }
            return
        case .connect(let connectCode):
            attach = .connect(connectCode)
            return
        case .nodePairing, .unusable, .notApassy:
            attach = .failed(code.problem ?? ApassyCode.notApassyText)
            return
        case .deviceLink(let deviceLink):
            trimmed = deviceLink.text
        }
        if let problem = JoinModel.deviceNameProblem(deviceName) {
            attach = .failed(problem)
            return
        }
        let name = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
        let dials = VaultText.hasConnectRoute(trimmed)
        attach = .starting
        do {
            let team = VaultText.linkTeam(trimmed) ?? status.teamID
            let renews = renewsBeforeAttach(team: team, handoff: trimmed.contains("&handoff="))
            let key = try renews ? signers.renew(team: team) : signers.joinKey(team: team)
            let info: AttachInfo
            do {
                info = try await service.joinAttach(link: trimmed, deviceName: name, answerKey: key)
            } catch let error as VaultError where error.code == .removed {
                // The core proved the removal, and this is the answer key of the removed row. It did
                // not use the link: a new key, once, and the same link again.
                guard isCurrentAttach(generation), attach == .starting else { return }
                guard !renews, team != nil, !isTeamOfAnotherVault(team) else { throw error }
                info = try await service.joinAttach(
                    link: trimmed, deviceName: name, answerKey: signers.renew(team: team))
            }
            onDeviceName(name)
            guard isCurrentAttach(generation), attach == .starting else { return }
            attach = .waiting(info)
            attachTask?.cancel()
            attachTask = Task { [weak self] in await self?.pollAttach(every: pollInterval, generation: generation, dials: dials) }
        } catch let error as CompanionKeyError {
            guard isCurrentAttach(generation), attach == .starting else { return }
            attach = .failed("To answer here, Apassy needs Face ID on this iPhone. \(error.localizedDescription)")
        } catch let error as VaultError where error.code == .relayUnreachable && VaultText.isPinnedLink(trimmed) {
            // The node of the link did not answer, on Tailscale or through its dial.
            let message = await MacReach.unreachableNote(mac: nil, dials: dials, service: service)
            guard isCurrentAttach(generation), attach == .starting else { return }
            attach = .failed(message)
        } catch {
            guard isCurrentAttach(generation), attach == .starting else { return }
            attach = .failed(error.localizedDescription)
        }
    }

    /// Whether a connection to `team` gets a new answer key before the core sees the link. Each
    /// questions team has its own key, and a new one ends the old: only when the last list was read
    /// for the vault that is open now, and it shows no team or the removal of this iPhone. After any
    /// other read the connection may still work, and the core decides (`removed`).
    private func renewsBeforeAttach(team: String?, handoff: Bool) -> Bool {
        guard statusIsRead, statusVaultID == vault?.vault?.id, vault?.isUnlocked ?? true,
            team != nil, !isTeamOfAnotherVault(team)
        else { return false }
        // iOS can keep Keychain keys after a reinstall. A handoff to a vault without a connection gets
        // a new key, so removing the old device cannot also revoke this one.
        if handoff { return !status.enabled || status.removed }
        return status.removed && (status.teamID == nil || team == status.teamID)
    }

    /// Whether the sheet hands a Connect code to the join of Apassy Connect.
    var handsOn: Bool {
        if case .connect = attach { return true }
        return false
    }

    private func isCurrentAttach(_ generation: Int) -> Bool {
        generation == attachGeneration && !Task.isCancelled
    }

    private func pollAttach(every interval: Duration, generation: Int, dials: Bool) async {
        // Read once for each time that the node stops answering, not at each poll.
        var readDial = false
        while isCurrentAttach(generation), case .waiting = attach {
            try? await Task.sleep(for: interval)
            guard isCurrentAttach(generation), case .waiting = attach else { return }
            do {
                let info = try await service.joinAttachPoll()
                guard isCurrentAttach(generation), case .waiting = attach else { return }
                attachNotice = nil
                readDial = false
                if info.state == .attached {
                    attach = .attached
                    await refresh()
                    guard isCurrentAttach(generation), attach == .attached else { return }
                    registerPushesIfOn()
                    return
                }
                attach = .waiting(info)
            } catch let error as VaultError where [.joinRefused, .linkInvalid, .invalidInput].contains(error.code) {
                guard isCurrentAttach(generation), case .waiting = attach else { return }
                attach = .failed(error.message)
                return
            } catch {
                guard isCurrentAttach(generation), case .waiting = attach else { return }
                if readDial { continue }
                var line: String?
                if dials, (error as? VaultError)?.code == .relayUnreachable {
                    readDial = true
                    line = MacReach.unreachableLine(mac: nil, connect: try? await service.connectStatus())
                    guard isCurrentAttach(generation), case .waiting = attach else { return }
                }
                attachNotice = line
                    ?? "Waiting for the connection keys. Check your internet connection and keep the pairing screen open on the Mac. Apassy will try again."
            }
        }
    }

    func cancelAttach() {
        attachNotice = nil
        attachGeneration += 1
        attachTask?.cancel()
        attachTask = nil
        if case .waiting = attach { Task { try? await service.joinAttachCancel() } }
        attach = nil
    }

    func dismissAttach() {
        attachNotice = nil
        attachGeneration += 1
        attachTask?.cancel()
        attachTask = nil
        attach = nil
    }

    /// Wait for the poll of a connection to end, for the tests.
    func attachFinished() async {
        await attachTask?.value
    }
}
