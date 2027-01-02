import ApassyCompanionKit
import Synchronization
import ApassyVaultCore
import ApassyVaultDemo
import ApassyVaultKit
import AuthenticationServices
import Foundation
import Observation
import UIKit

/// Which part of the app shows: the welcome, the join flow, the companion alone, or the vault
/// (its lock screen or its tabs). It owns the vault model and the companion model.
///
/// The demo ("Try the Demo", `-ApassyDemo`) is a second root of its own over `DemoAppSession`: the
/// same screens, with a vault in memory. `AppShell` shows one root at a time.
@MainActor
@Observable
final class RootModel {
    enum Screen {
        case starting
        /// The vault core could not start: no App Group, or the core failed.
        case failed(String)
        /// No vault and no pairing.
        case welcome
        case addVault
        case iCloud(ICloudVaultModel)
        /// A vault of the Apassy Connect account of this iPhone.
        case connectVault(ConnectVaultModel)
        case join(JoinModel)
        /// No vault: only the approval of agent runs.
        case companion
        /// The lock screen or the tabs of the vault.
        case vault
    }

    private(set) var screen: Screen = .starting
    /// This root is the demo: a vault of synthetic data in memory (`DemoAppSession`).
    let isDemo: Bool
    let companion: AppModel
    let settings: VaultSettings
    private(set) var vault: VaultModel?
    /// Questions through the relay of the vaults on this iPhone (contract relay-questions-v1).
    private(set) var questions: QuestionsModel?
    /// The Requests switch of this iPhone through Apassy Connect. Nil in the demo.
    private(set) var connectRequests: ConnectRequestsModel?
    /// The Apple Watch through Apassy Connect. Nil in the demo.
    private(set) var watchRequests: WatchRequestsSetup?
    /// The Apple Watch switch in Settings › Devices.
    private(set) var watchSwitch: WatchSwitchModel?
    /// The agents that the Macs publish for the vaults on this iPhone (contract relay-feed-v1).
    private(set) var agents: AgentsModel?
    /// The answer keys of this iPhone, one per questions team: the joins and the questions use them.
    let answerSigners: any AnswerSigners
    /// The owner opened the notification of a question: the vault tabs show Questions.
    var questionsRequested = false
    /// "Connect this iPhone" of Requests, asked from another flow (`connectInstead`): Requests
    /// opens it, with the device link that was scanned there, if any.
    private(set) var connectRequest: ConnectRequest?
    /// Imports from and exports to another app (Apple's credential exchange).
    private(set) var exchange: CredentialExchangeModel?
    /// Moves an item to another open vault. Nil without the vault core: the demo and the previews.
    private(set) var transfer: VaultTransferService?
    /// An import token that arrived before the vault model existed (a cold start).
    @ObservationIgnored private var earlyImportToken: UUID?
    /// Where Cancel of the join flow goes back to.
    @ObservationIgnored private var beforeJoin: Screen = .welcome
    @ObservationIgnored private var vaultBeforeAdd: String?
    /// The tab that shows, and whether Settings is over it. `VaultTabView` keeps it.
    @ObservationIgnored var shownPlace = ReturnPlace()
    /// Where the owner started to add a vault or to join. The tabs open there again, after the unlock.
    @ObservationIgnored private var returnPlace: ReturnPlace?
    /// The page on which the tabs open Settings. Nil: its list.
    @ObservationIgnored var settingsPage: SettingsView.Page?
    /// The keychain, the App Group, the core, AutoFill, and push. The demo uses only its pasteboard.
    @ObservationIgnored private let world: any AppWorld
    /// The models of the demo, held while this root is the demo.
    @ObservationIgnored private let demo: DemoAppSession?
    /// "Try the Demo" (`AppShell.openDemo`).
    @ObservationIgnored var onTryDemo: @MainActor () -> Void = {}
    /// "Leave Demo" (`AppShell.leaveDemo`).
    @ObservationIgnored var onLeaveDemo: @MainActor () -> Void = {}

    /// The root of the vaults on this iPhone.
    init(world: any AppWorld) {
        self.world = world
        isDemo = false
        demo = nil
        companion = AppModel()
        settings = VaultSettings(defaults: world.sharedSettings())
        answerSigners = Self.makeAnswerSigners(world: world)
        companion.connectInstead = { [weak self] code in self?.connectInstead(code: code) }
    }

    /// The root of the demo: its models are in memory, and the companion has no pairing.
    init(demo: DemoAppSession, world: any AppWorld) {
        self.world = world
        isDemo = true
        self.demo = demo
        companion = AppModel(store: InMemoryPairingStore())
        settings = demo.settings
        answerSigners = demo.answerSigners
        vault = demo.vault
        questions = demo.questions
        agents = demo.agents
        companion.connectInstead = { [weak self] code in self?.connectInstead(code: code) }
    }

    /// "Not available in the demo" for an action that needs a Mac, the relay, or iOS outside the app.
    func showNotAvailableInDemo() {
        Toast.shared.show(DemoAppSession.notAvailableText)
    }

    /// "Try the Demo": the demo replaces this root until the owner leaves it.
    func tryDemo() {
        guard !isDemo else { return }
        onTryDemo()
    }

    /// "Leave Demo": back to the first screen, and every value of the demo goes.
    func leaveDemo() {
        guard isDemo else { return }
        vault?.gate.cancel()
        onLeaveDemo()
    }

    var companionIsPaired: Bool {
        if case .paired = companion.phase { return true }
        return false
    }

    /// The open vault belongs to the Apassy Connect account: its screens name no route.
    var isManaged: Bool { vault?.vault?.isConnect == true }

    // MARK: Start

    func start() async {
        if case .starting = companion.phase { companion.start() }
        if vault == nil {
            do {
                let made = try makeVault()
                vault = made
                exchange = CredentialExchangeModel(vault: made, system: Self.exchangeSystem())
                transfer = makeTransfer(vault: made)
                makeQuestions(vault: made)
                makeConnectRequests(vault: made)
                if let token = earlyImportToken {
                    earlyImportToken = nil
                    exchange?.receive(token: token)
                }
            } catch {
                screen = .failed(error.localizedDescription)
                return
            }
        }
        guard let vault else { return }
        #if DEBUG && targetEnvironment(simulator)
            await PreviewJoin.prepare(vault.service, signers: answerSigners)
        #endif
        await vault.start()
        if let error = vault.startError {
            screen = .failed(error)
            return
        }
        route()
    }

    /// Show the vault when there is one, else the companion when it is paired, else the welcome.
    func route() {
        if isDemo {
            // The demo has its one vault; without it there is nothing to show.
            if vault?.hasVault == true { screen = .vault } else { onLeaveDemo() }
            return
        }
        if vault?.hasVault == true {
            screen = .vault
        } else if companionIsPaired {
            screen = .companion
        } else {
            screen = .welcome
        }
    }

    // MARK: Actions

    /// "Add your vault" on the welcome, and "Add another vault" in Settings.
    func addVault() {
        guard !isDemo else { return showNotAvailableInDemo() }
        guard let vault else { return }
        switch screen {
        case .addVault, .iCloud, .connectVault, .join: return
        default: break
        }
        vault.stopSync()
        beforeJoin = screen
        vaultBeforeAdd = vault.vault?.id
        if case .vault = screen { returnPlace = shownPlace } else { returnPlace = nil }
        if case .failed = beforeJoin { beforeJoin = .welcome }
        screen = .addVault
    }

    func joinTeam(purpose: JoinModel.Purpose = .vault) {
        guard case .addVault = screen, let vault else { return }
        if purpose == .account { returnPlace?.page = .connect }
        screen = .join(
            JoinModel(
                service: vault.service, passphraseStore: vault.passphraseStore, settings: settings,
                biometry: vault.gate.biometry, deviceName: settings.deviceName ?? DeviceName.current(),
                purpose: purpose,
                isAway: { [weak vault] in vault?.isInBackground ?? false },
                answerKey: { [answerSigners] team in try answerSigners.joinKey(team: team) },
                onFinished: { [weak self] _ in self?.finishAddVault(openRequests: purpose == .approvals) },
                onCancel: { [weak self] in self?.cancelAddVault() },
                onCompanionCode: { [weak self] code in self?.pairCompanion(code: code) }))
    }

    /// A companion QR can arrive in the relay scanner. Keep its existing owner confirmation,
    /// Face ID, and Mac confirmation; never replace a companion that is already paired.
    private func pairCompanion(code: String) -> String? {
        if let problem = prepareCompanion(code: code) { return problem }
        openPreparedCompanion()
        return nil
    }

    /// Prepare first, so a scanner sheet can finish dismissing before navigation changes.
    private func prepareCompanion(code: String) -> String? {
        guard case .pairing(let model) = companion.phase else {
            return
                "This iPhone is already paired with a Mac on Wi-Fi. To answer another Mac, on that Mac open Apassy › Settings › Devices › Add Device…"
        }
        return model.receiveCode(code)
    }

    func openPreparedCompanion() {
        guard case .pairing(let model) = companion.phase, model.hasScannedCode else { return }
        vault?.startSync()
        screen = .companion
    }

    /// Continue of the companion flow returns to the vault when this iPhone already has one.
    func companionPairingFinished() {
        guard case .companion = screen, companionIsPaired, vault?.hasVault == true else { return }
        route()
    }

    /// Leaving the companion setup cancels any pending signing or polling. A completed pairing
    /// is handed over instead of deleting the keys that were just saved.
    func leaveCompanionPairing() {
        if case .pairing(let model) = companion.phase {
            if case .paired = model.step {
                model.finish()
            } else {
                model.backToWelcome()
            }
        }
        route()
    }

    /// "Create a vault": a vault that needs no Mac.
    func createVault() { addVaultWithoutMac(.new) }

    func addICloudVault(openRequests: Bool = false) { addVaultWithoutMac(.iCloudFile, openRequests: openRequests) }

    private func addVaultWithoutMac(_ origin: ICloudVaultModel.Origin, openRequests: Bool = false) {
        guard case .addVault = screen, let vault else { return }
        screen = .iCloud(
            ICloudVaultModel(
                origin: origin,
                service: vault.service, passphraseStore: vault.passphraseStore, settings: settings,
                biometry: vault.gate.biometry,
                isAway: { [weak vault] in vault?.isInBackground ?? false },
                readAutoFillEnabled: { await ASCredentialIdentityStore.shared.state().isEnabled },
                openAutoFillSettings: { try await ASSettingsHelper.openCredentialProviderAppSettings() },
                onFinished: { [weak self] _ in self?.finishAddVault(openRequests: openRequests) },
                onCancel: { [weak self] in self?.cancelAddVault() }))
    }

    /// Whether the service can open the vaults of a Connect account (the core can).
    var offersConnectVaults: Bool { vault?.service is any ConnectVaultOpening }

    /// "Apassy Connect" of "Add a vault": a vault of the account of this iPhone.
    func addConnectVault() {
        guard case .addVault = screen, let vault,
            let service = vault.service as? any ConnectVaultOpening
        else { return }
        let store = vault.passphraseStore
        screen = .connectVault(
            ConnectVaultModel(
                service: service, biometry: vault.gate.biometry,
                keepPassphrase: { [settings] passphrase, vaultID in
                    try store.save(passphrase, vaultID: vaultID)
                    settings.setFaceIDUnlock(true, vaultID: vaultID)
                },
                onFinished: { [weak self] _ in self?.finishAddVault() },
                onCancel: { [weak self] in self?.cancelAddVault() }))
    }

    /// This iPhone is on no account yet: the scan of the code of the Mac, from the same start.
    func joinFromConnectVault() {
        guard case .connectVault(let model) = screen, model.step == .notSignedIn else { return }
        screen = .addVault
        let start = returnPlace
        joinTeam(purpose: .account)
        returnPlace = start
    }

    /// `openRequests`: the owner came to approve agent runs, so the vault opens on Requests, where
    /// "Connect this iPhone" and the notifications are.
    private func finishAddVault(openRequests: Bool = false) {
        Task {
            await vault?.didJoin()
            route()
            if openRequests, case .vault = screen { questionsRequested = true }
        }
    }

    /// One sentence before the owner leaves the setup: `cancelAddVault` selects the earlier vault again
    /// and a new vault takes its place, and both lock it. Nil when nothing is open.
    var lockNotice: String? {
        guard vaultBeforeAdd != nil, let vault, vault.isUnlocked else { return nil }
        guard vault.openVaults.count < 2 else { return "Your open vaults lock when you leave this setup." }
        return "“\(vault.vault?.name ?? "Your vault")” locks when you leave this setup."
    }

    /// The place to open again, once. A request that the owner opened goes first.
    func takeReturnPlace() -> ReturnPlace? {
        defer { returnPlace = nil }
        return questionsRequested ? nil : returnPlace
    }

    func cancelAddVault() {
        Task {
            if let id = vaultBeforeAdd { try? await vault?.service.select(vaultID: id) }
            await vault?.didJoin()
            screen = beforeJoin
            if vault?.hasVault == true || companionIsPaired { route() }
            vault?.startSync()
        }
    }

    /// "Receive requests from your Mac" on the welcome. Approvals reach an iPhone through a vault on it: the
    /// code of "Add Device…" in Settings > Devices of the Mac adds the vault of a Mac
    /// that syncs through the relay, with its approvals. The Wi-Fi pairing of the companion has no
    /// new codes on the Mac (ADR 0028), so it is no longer a way in.
    func approveOnly() {
        guard !isDemo else { return showNotAvailableInDemo() }
        addVault()
        joinTeam(purpose: .approvals)
    }

    // MARK: One way in

    /// The flow that takes the code of "Add Device…" on the Mac, instead of a Wi-Fi pairing: the
    /// Mac makes no new Wi-Fi codes (ADR 0028). `code` is a device link or a Connect code that the
    /// Wi-Fi scanner read, or nil for "Connect this iPhone" of its welcome.
    ///
    /// - A Connect code: the join of Apassy Connect.
    /// - With a vault on this iPhone: "Connect this iPhone" of Requests, with the device link.
    /// - Without one: "Receive requests from your Mac", which adds the vault of the Mac with its approvals.
    func connectInstead(code: String?) {
        guard !isDemo else { return showNotAvailableInDemo() }
        leaveCompanionPairing()
        if let code, case .connect(let connectCode) = ApassyCode.classify(code) {
            return joinConnect(code: connectCode)
        }
        if vault?.hasVault == true {
            connectRequest = ConnectRequest(code: code)
            questionsRequested = true
        } else {
            approveOnly()
            if let code, case .join(let model) = screen { model.handleCode(code) }
        }
    }

    /// Requests takes the pending "Connect this iPhone".
    func takeConnectRequest() -> ConnectRequest? {
        defer { connectRequest = nil }
        return connectRequest
    }

    /// A code of Apassy Connect read by another scanner: the join of Connect (the name of this
    /// iPhone, then the six words), over the screen that shows now. It adds no vault.
    func joinConnect(code: String) {
        guard !isDemo else { return showNotAvailableInDemo() }
        addVault()
        joinTeam()
        returnPlace?.page = .connect
        if case .join(let model) = screen { model.handleCode(code) }
    }

    /// The sheet of "Connect this iPhone" closed: the flow of a code that it handed on opens now.
    /// Returns whether this iPhone was connected, so the host can open Requests.
    @discardableResult
    func connectSheetDismissed() -> Bool {
        guard let questions else { return false }
        let step = questions.attach
        questions.dismissAttach()
        switch step {
        case .companion?: openPreparedCompanion()
        case .connect(let code)?: joinConnect(code: code)
        default: break
        }
        return step == .attached
    }

    /// "Vault in iCloud Drive" on the approvals instructions: the vault comes from Files, and
    /// Requests connects it after.
    func approvalsFromICloud() {
        guard case .join(let model) = screen, model.purpose == .approvals else { return }
        screen = .addVault
        addICloudVault(openRequests: true)
    }

    /// The core failed, but a Mac on Wi-Fi is paired: its approvals still work without the vault.
    func showCompanion() {
        guard !isDemo, companionIsPaired else { return }
        screen = .companion
    }

    /// The vault left this iPhone: the next vault, the companion, or the welcome.
    func didRemoveVault() {
        route()
    }

    /// The scene phase changed: the vault closes in the background and opens again on return.
    /// Synchronous, so the vault knows at once that the app is away, before anything awaits.
    func scenePhaseChanged(_ phase: AppPhase) {
        guard let vault else { return }
        switch phase {
        case .background:
            if case .iCloud(let model) = screen { model.enterBackground() }
            if case .connectVault(let model) = screen { model.enterBackground() }
            exchange?.enterBackground()
            watchRequests?.enterBackground()
            vault.enterBackground()
        case .active:
            if case .iCloud(let model) = screen { model.enterForeground() }
            if case .connectVault(let model) = screen { Task { await model.enterForeground() } }
            vault.enterForeground()
        case .inactive:
            // The Face ID prompt and the camera dialog of the app keep what they show.
            vault.enterInactive(appPrompt: PrivacyCover.shared.hasSystemPrompt)
        }
    }

    // MARK: Credential exchange

    /// iOS opened Apassy to import what another app exports. The import waits for the unlock and
    /// the owner check; the token alone reads nothing.
    func receiveCredentialExchange(_ activity: NSUserActivity) {
        guard !isDemo, activity.activityType == ASCredentialExchangeActivity,
            let token = activity.userInfo?[ASCredentialImportToken] as? UUID
        else { return }
        if let exchange {
            exchange.receive(token: token)
        } else {
            earlyImportToken = token
        }
    }

    /// The managers of the system. The export keeps one manager from the sheet to the hand-off.
    private static func exchangeSystem() -> CredentialExchangeModel.System {
        let session = ExportSession()
        return CredentialExchangeModel.System(
            importCredentials: { token in try await ASCredentialImportManager().importCredentials(token: token) },
            requestExport: { try await session.request() },
            exportCredentials: { data in try await session.send(data) })
    }

    // MARK: Questions

    /// One answer key per questions team in the keychain; a team whose row holds the shared key of
    /// an earlier version keeps it (`TeamAnswerSigners`).
    private static func makeAnswerSigners(world: any AppWorld) -> any AnswerSigners {
        #if DEBUG && targetEnvironment(simulator)
            if ProcessInfo.processInfo.arguments.contains("-ApassyPreviewVault") {
                return TeamAnswerSigners(store: PreviewAnswerKeyStore())
            }
        #endif
        return TeamAnswerSigners(store: world.keychainAnswerKeyStore())
    }

    private func makeQuestions(vault: VaultModel) {
        let push = world.pushPermission()
        let model = QuestionsModel(
            service: vault.service, signers: answerSigners, push: push,
            deviceName: settings.deviceName ?? DeviceName.current(), defaults: world.sharedSettings(),
            onCompanionCode: { [weak self] code in self?.prepareCompanion(code: code) },
            onDeviceName: { [settings] name in settings.deviceName = name })
        model.follow(vault)
        model.onRead = { [weak self] in
            Task {
                await self?.watchRequests?.refreshWatch()
                await self?.watchSwitch?.load()
            }
        }
        questions = model
        if let registrar = push as? PushRegistrar {
            registrar.onToken = { [weak model] token in
                Task { await model?.receivePushToken(token) }
            }
            registrar.onOpen = { [weak self] in self?.questionsRequested = true }
        }
        // The removals of exceptions sign with the answer key of the row in each vault's team.
        let agents = AgentsModel(
            service: vault.service, signers: answerSigners,
            registeredKey: { [weak model] vaultID, team in model?.registeredAnswerKey(vaultID: vaultID, team: team) },
            keys: Self.agentKeys(model, service: vault.service))
        agents.isManaged = { [weak vault] id in vault?.vaults.first { $0.id == id }?.isConnect == true }
        vault.agents = agents
        self.agents = agents
    }

    private func makeConnectRequests(vault: VaultModel) {
        connectRequests = ConnectRequestsModel(
            hooks: .init(
                session: { [weak vault] in vault?.requestsSession },
                service: { [weak vault] id in vault?.service.bound(to: id) as? any ConnectRequestsCalling },
                registration: { [weak self] id in
                    let row = self?.questions?.contexts.first { $0.vaultID == id || $0.vaultID.isEmpty }?.status
                    return .init(team: row?.teamID, answerKey: row?.answerKey)
                },
                deviceName: { [settings] in settings.deviceName ?? DeviceName.current() },
                sync: { [weak vault] in await vault?.syncRequests() ?? false },
                syncedAt: { [weak vault] in
                    vault?.syncStatus.flatMap { $0.state == .ok ? $0.lastSyncAt : nil }
                },
                changed: { [weak self] in await self?.questions?.refresh() }),
            signers: answerSigners,
            // No Face ID window: turning requests on always asks now.
            freshCheck: PromptTrackingOwnerCheck(inner: BiometricOwnerCheck()))
        let watch = WatchRequestsSetup(
            hooks: .init(
                session: { [weak vault] in vault?.requestsSession },
                service: { [weak vault] id in vault?.service.bound(to: id) as? any WatchRequestsCalling },
                sync: { [weak vault] in await vault?.syncRequests() ?? false },
                begin: { vaultID in try await AppleWatchLink.shared.beginRequests(vaultID: vaultID, fresh: true) },
                // The core finds the open vault by the pinned address of the request.
                forward: { [weak self] request in
                    guard let service = await self?.vault?.service as? any WatchRequestsCalling else {
                        throw VaultError(.locked, WatchRequestsSetup.openText)
                    }
                    return try await service.requestsForward(request: request)
                },
                notify: { vaultID in await AppleWatchLink.shared.refreshRequests(vaultID: vaultID) },
                // Face ID on this iPhone stands in for the click on the Mac.
                write: { [weak self] service, offer in
                    guard let watchSwitch = self?.watchSwitch else {
                        throw VaultError(.locked, WatchRequestsSetup.openText)
                    }
                    try await watchSwitch.grant(service, offer: offer)
                }))
        watchRequests = watch
        let watchSwitch = WatchSwitchModel(
            hooks: .init(
                session: { [weak vault] in vault?.requestsSession },
                service: { [weak vault] id in vault?.service.bound(to: id) as? any WatchRequestsCalling },
                watch: { AppleWatchLink.shared.watch },
                registration: { [weak self] id in
                    let row = self?.questions?.contexts.first { $0.vaultID == id || $0.vaultID.isEmpty }?.status
                    return .init(team: row?.teamID, answerKey: row?.answerKey)
                },
                sync: { [weak vault] in await vault?.syncRequests() ?? false }),
            signers: answerSigners, setup: watch)
        vault.onRequestsEnd = { [weak self] in self?.endRequestsWork() }
        guard vault.service is any WatchRequestsCalling else { return }
        self.watchSwitch = watchSwitch
        AppleWatchLink.shared.requests = watch
        AppleWatchLink.shared.onChange = { [weak watchSwitch] in Task { await watchSwitch?.load() } }
        AppleWatchLink.shared.activate()
    }

    /// A lock, or the end of the Connect account: no step that runs goes on, and no answer waits.
    func endRequestsWork() {
        connectRequests?.reset()
        watchRequests?.reset()
        watchSwitch?.reset()
    }

    /// The keys of a vault that is not selected, read again with Face ID before a removal on its
    /// Macs (`QuestionsModel.readKeys`).
    private static func agentKeys(_ questions: QuestionsModel, service: any VaultService) -> AgentKeys {
        #if DEBUG && targetEnvironment(simulator)
            // `-ApassyPreviewAgents othervault`: the Simulator has no Face ID, so the passphrase of
            // the preview stands in for the one stored behind it, for Work only.
            if UserDefaults.standard.string(forKey: "ApassyPreviewAgents") == "othervault",
                let preview = service as? PreviewVaultService
            {
                return AgentKeys(
                    canRead: { $0 == PreviewVaultService.workFeedVaultID },
                    read: { vaultID, _, _ in
                        do {
                            _ = try await preview.questionsUnlock(
                                vaultID: vaultID, passphrase: PreviewVaultService.passphrase)
                            return .read
                        } catch {
                            return .failed(error.localizedDescription)
                        }
                    })
            }
        #endif
        return questions.agentKeys
    }

    // MARK: The service

    private func makeVault() throws -> VaultModel {
        let service = try makeService()
        let settings = settings
        let world = world
        let gate = OwnerGate(check: PromptTrackingOwnerCheck(inner: BiometricOwnerCheck(window: .app)), service: service)
        var hooks = VaultModel.Hooks()
        hooks.endFaceIDWindow = { world.endFaceIDWindow() }
        hooks.copy = { value, secret in world.copy(value, secret: secret, clearAfter: settings.clearAfter) }
        hooks.replaceIdentities = { identities, vaultID in await world.replaceIdentities(identities, vaultID: vaultID) }
        hooks.removeAllIdentities = { await world.removeAllIdentities() }
        hooks.beginBackgroundWork = { BackgroundWork.begin($0) }
        return VaultModel(
            service: service, settings: settings, gate: gate,
            passphraseStore: PromptTrackingPassphraseStore(inner: world.keychainPassphraseStore()), hooks: hooks)
    }

    /// One service for the app: the core keeps one preview, and the result of a move that a lock
    /// covered is still there when the owner opens the move again.
    private func makeTransfer(vault: VaultModel) -> VaultTransferService? {
        guard let core = vault.service as? any VaultTransferCore else { return nil }
        #if DEBUG && targetEnvironment(simulator)
            // The preview reviews a move for the pictures of the design scenes only.
            if vault.service is PreviewVaultService, !DesignScenes.isOn { return nil }
        #endif
        let world = world
        let gone = VaultError(.locked, "The vault is locked.")
        return VaultTransferService(
            core: core, gate: vault.gate,
            hooks: .over(
                vault,
                endFaceIDWindow: { world.endFaceIDWindow() },
                beginBackgroundWork: { BackgroundWork.begin($0) },
                pauseSync: { [weak vault] in
                    guard let vault else { throw gone }
                    try await vault.beginTransferSyncPause()
                    return { vault.endTransferSyncPause() }
                },
                sync: { [weak vault] vaultID in
                    guard let vault else { throw gone }
                    try await vault.syncForTransfer(vaultID)
                },
                reload: { [weak vault] in await vault?.reloadAfterTransfer() }))
    }

    private func makeService() throws -> any VaultService {
        #if targetEnvironment(simulator)
            // Development aids of the Simulator: a vault of synthetic data in memory. The AutoFill
            // extension reads the flag and uses the same synthetic data.
            let arguments = ProcessInfo.processInfo.arguments
            let preview = arguments.contains("-ApassyPreviewVault")
            let empty = arguments.contains("-ApassyPreviewEmpty")
            SharedContainer.defaults.set(preview || empty, forKey: "ApassyPreviewVault")
            if empty { return PreviewVaultService(empty: true) }
            #if DEBUG
                if preview { PreviewAppearance.follow() }
                if preview, DesignScenes.isOn { return DesignScenes.service() }
            #endif
            if preview {
                return PreviewVaultService(empty: false, unlocked: arguments.contains("-ApassyPreviewUnlocked"))
            }
        #endif
        return try world.makeCoreService(deviceName: settings.deviceName)
    }
}

/// The calls are in `CoreVaultService+Transfer.swift`; the types of their answers are in the app.
extension CoreVaultService: VaultTransferCore {}

/// A tab, and the page of Settings over it.
struct ReturnPlace: Equatable {
    var tab = VaultTab.vault
    var showsSettings = false
    /// Only with `showsSettings`. "Add another vault" stands on the page of the vault.
    var page = SettingsView.Page(rawValue: "manage") ?? SettingsView.Page(rawValue: "general")
}

/// "Connect this iPhone" asked from another flow, for Requests to open.
struct ConnectRequest: Equatable {
    let id = UUID()
    /// The device link that the other flow read, or nil.
    let code: String?
}

/// The app as it is: the core over the App Group folder, the App Group defaults, the keychain, the
/// AutoFill identity store, APNs, and the pasteboard (`AppWorld`).
@MainActor
final class LiveAppWorld: AppWorld {
    /// One wanted state of the AutoFill identities, written in order (`AutoFillIdentityPublisher`).
    private let publisher: AutoFillIdentityPublisher

    init() {
        publisher = AutoFillIdentityPublisher(
            store: AutoFillIdentityPublisher.Store(
                replace: { identities, vaultID in try await CredentialIdentitySync.replace(with: identities, vaultID: vaultID) },
                removeAll: { try await CredentialIdentitySync.removeAll() },
                isBusy: { CredentialIdentitySync.isBusy($0) }))
    }

    func copy(_ value: String, secret: Bool, clearAfter: ClearAfter) {
        SecureClipboard.copy(value, secret: secret, seconds: clearAfter.seconds)
        Toast.shared.show(secret ? "Copied. Clears in \(clearAfter.label)." : "Copied")
    }

    func makeCoreService(deviceName: String?) throws -> any VaultService {
        guard let directory = SharedContainer.dataDirectory() else {
            throw VaultError(
                .io, "Apassy cannot open its data folder on this iPhone: the App Group of the app is missing.")
        }
        return try CoreVaultService(dataDirectory: directory, deviceName: deviceName ?? DeviceName.current(), role: .app)
    }

    func sharedSettings() -> any SettingsStore { SharedContainer.defaults }

    func keychainPassphraseStore() -> any PassphraseStore { KeychainPassphraseStore(window: .app) }

    func keychainAnswerKeyStore() -> any AnswerKeyStore { KeychainAnswerKeyStore() }

    func replaceIdentities(_ identities: IdentitySet, vaultID: String) async {
        publisher.replace(identities, vaultID: vaultID)
    }

    func removeAllIdentities() async { await publisher.removeAll() }

    func pushPermission() -> any PushPermission { PushRegistrar.shared }

    func endFaceIDWindow() { FaceIDWindow.app.end() }
}

/// One export of the credential exchange: the sheet of the system, then the hand-off with the same
/// manager. Apassy has one AutoFill extension, so the manager exports for it.
@MainActor
private final class ExportSession {
    /// The manager is not Sendable, and its calls are not isolated. One export uses it from one
    /// task, one call after the other, so it never runs two calls at once.
    private struct Manager: @unchecked Sendable {
        let manager: ASCredentialExportManager
    }

    private var current: Manager?

    func request() async throws -> ASExportedCredentialData.FormatVersion {
        guard let window = Self.window() else {
            throw VaultError(.internal, "Apassy has no window to show the export in.")
        }
        let manager = Manager(manager: ASCredentialExportManager(presentationAnchor: window))
        current = manager
        return try await Self.request(manager, extensionID: Bundle.main.bundleIdentifier.map { $0 + ".autofill" })
    }

    func send(_ data: ASExportedCredentialData) async throws {
        guard let manager = current else { throw VaultError(.internal, "The export was not started.") }
        defer { current = nil }
        try await Self.send(manager, data)
    }

    private nonisolated static func request(_ box: Manager, extensionID: String?) async throws
        -> ASExportedCredentialData.FormatVersion
    {
        try await box.manager.requestExport(for: extensionID).formatVersion
    }

    private nonisolated static func send(_ box: Manager, _ data: ASExportedCredentialData) async throws {
        try await box.manager.exportCredentials(data)
    }

    private static func window() -> UIWindow? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let windows = scenes.flatMap(\.windows)
        return windows.first(where: \.isKeyWindow) ?? windows.first
    }
}

#if DEBUG && targetEnvironment(simulator)
    /// `-ApassyPreviewJoin link-used|refused|words-differ|silent|certificate|requests-on|requests-off`:
    /// how the next join of the preview vault ends. Nothing is sent.
    private enum PreviewJoin {
        static func prepare(_ service: any VaultService, signers: any AnswerSigners) async {
            guard let mode = UserDefaults.standard.string(forKey: "ApassyPreviewJoin"),
                let preview = service as? PreviewVaultService
            else { return }
            switch mode {
            case "link-used":
                await preview.failNextJoin(
                    VaultError(
                        .linkInvalid,
                        "This link does not work: it was used, it expired, or it is not valid. Make a new link on the Mac."))
            case "silent":
                // With the link of a node it is the Mac that does not answer.
                await preview.failNextJoin(
                    VaultError(.relayUnreachable, "The relay cannot be reached. Check the connection."))
            case "certificate":
                await preview.failNextJoin(VaultError(.pinMismatch, "This node's certificate changed. Pair again."))
            case "refused":
                await preview.failJoinPolls([
                    VaultError(
                        .joinRefused, "The Mac refused this iPhone, or the link expired. Make a new link on the Mac.")
                ])
            case "words-differ":
                await preview.failJoinPolls([
                    VaultError(
                        .safetyMismatch,
                        "The relay's words differ from this iPhone's. Do not confirm on the Mac. Cancel, and make a new link.")
                ])
            case "requests-on":
                await preview.setQuestions(enabled: true, answerKey: try? signers.joinKey(team: "t_7k2m5q4x3c"))
            case "requests-off":
                await preview.setQuestions(enabled: false)
            default: break
            }
        }
    }

    /// Explicit synthetic previews use ephemeral keys and never create a Keychain item.
    private final class PreviewAnswerKeyStore: AnswerKeyStore {
        private let keys = Mutex<[String: SoftwareKeys]>([:])

        func load(service: String) throws -> (any CompanionKeys)? {
            keys.withLock { $0[service] }
        }

        func create(service: String) throws -> any CompanionKeys {
            keys.withLock { stored in
                let made = SoftwareKeys()
                stored[service] = made
                return made
            }
        }
    }
#endif
