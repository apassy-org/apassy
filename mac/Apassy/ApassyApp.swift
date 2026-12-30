import AppKit
import ApassyMacKit
import Carbon
import SwiftUI

struct ApassyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    private var model: SessionModel { delegate.model }

    var body: some Scene {
        Window("Apassy", id: "main") {
            MainWindow(model: model, usesTemporaryData: delegate.usesTemporaryData)
                .environment(delegate.questions)
                .environment(delegate.setupCodes)
                .modifier(DomainEnvironment(context: delegate.domainContext))
        }
        .defaultSize(width: 1080, height: 690)
        .commands {
            NewCredentialCommands()
            R9WindowCommands()
            CommandGroup(after: .newItem) {
                Button("Lock Vault") {
                    Task { await model.lock() }
                }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(model.session?.state != .unlocked || model.isWorking)
            }
        }

        MenuBarExtra {
            MenuBarRoot(session: model, questions: delegate.questions, summon: delegate.summon)
                .modifier(DomainEnvironment(context: delegate.domainContext))
        } label: {
            MenuBarLabel(count: delegate.questions.waiting.count)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsRoot(session: model)
                .modifier(DomainEnvironment(context: delegate.domainContext))
        }
        .commands {
            CommandGroup(replacing: .appSettings) {
                if SettingsRoot.isAvailable { SettingsLink().keyboardShortcut(",", modifiers: .command) }
            }
        }
    }
}

@MainActor
private final class AppDelegate: NSObject, NSApplicationDelegate {
    let model: SessionModel
    let router = AppRouter()
    private let panelPresence: PanelPresenceEvents
    var domainContext: DomainContext {
        DomainContext(core: model.core, session: model, router: router, panelPresence: panelPresence)
    }

    private static let domains: [any AppDomain.Type] = [
        HistoryRoot.self, AgentsRoot.self, ItemActions.self, SettingsRoot.self, MenuBarRoot.self, SharingRoot.self,
        CardsRoot.self, UpdatesRoot.self, ToolsRoot.self, ReviewRoot.self, RemoteRoot.self, ConnectRoot.self,
        NoticesRoot.self,
    ]
    private let domainEvents = domains.map { _ in CoreEventReload() }
    private let questionEvents = CoreEventReload()
    private let termination = CoreTermination()
    let questions: QuestionsModel
    let setupCodes = SetupCodeInbox()
    let usesTemporaryData: Bool
    private let panel: RequestPanelController
    private let windowVisibility: OwnerWindowVisibility
    private var hotKey: GlobalHotKey?
    private var monitor: Any?

    override init() {
        let (transport, temporary) = Self.makeTransport()
        let core = MacCore(transport: transport)
        let isFake = transport is FakeTransport
        let model = SessionModel(core: core)
        let presence = PanelPresenceEvents()
        let questions = QuestionsModel(core: core, hasInlineTouchIDUnlock: isFake, presence: presence)
        panelPresence = presence
        self.model = model
        self.questions = questions
        usesTemporaryData = temporary
        panel = RequestPanelController(model: questions, session: model, simulatedTouchID: isFake, presence: presence)
        windowVisibility = OwnerWindowVisibility(core: core)
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        model.startEventReader { [weak self, weak questions] json in
            guard let self,
                  let event = try? JSONDecoder().decode(CoreEvent.self, from: Data(json.utf8)) else { return }
            if event.topics.contains("show_main") { self.router.showMainOnRequest() }
            if event.topics.contains("questions") || event.topics.contains("session") {
                self.questionEvents.schedule(event) { _ in await questions?.load() }
            }
            for (domain, events) in zip(Self.domains, self.domainEvents) {
                events.schedule(event) { await domain.receive($0) }
            }
        }
        for domain in Self.domains { domain.start(domainContext) }
        panel.start()
        windowVisibility.start()
        questions.start()
        Task { [questions] in await questions.load() }
        hotKey = GlobalHotKey(keyCode: UInt32(kVK_ANSI_A), modifiers: UInt32(cmdKey | shiftKey), id: 1) { [weak self] in self?.summon(nil) }
        Task { [model] in await model.load() }
        monitor = NSEvent.addLocalMonitorForEvents(
            matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]
        ) { [weak model] event in
            MainActor.assumeIsolated { model?.noteActivity() }
            return event
        }
    }

    /// An `otpauth` link from a website or another app. After a cold start it comes before
    /// `applicationDidFinishLaunching`. The main window shows it when the vault is unlocked.
    func application(_ application: NSApplication, open urls: [URL]) {
        var received = false
        for url in urls where setupCodes.receive(url) { received = true }
        // A website can open a link, so the window that it brings up must not start Touch ID.
        if received { router.showMainOnRequest() }
    }

    func summon(_ id: UInt64?) {
        Task { await panel.summon(id: id) }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        termination.begin(core: model.core, stop: { stopModels() }, reply: {
            sender.reply(toApplicationShouldTerminate: true)
        })
        return .terminateLater
    }

    private func stopModels() {
        setupCodes.discard()
        model.stopEventReader()
        questionEvents.cancel()
        for events in domainEvents { events.cancel() }
        for domain in Self.domains.reversed() { domain.stop() }
        router.present = nil
        router.presentMain = nil
        hotKey?.stop()
        hotKey = nil
        questions.stop()
        panel.stop()
        windowVisibility.stop()
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
    }

    private static func makeTransport() -> (any CoreTransport, Bool) {
        let process = ProcessInfo.processInfo
        #if DEBUG
        let arguments = process.arguments
        if let flag = arguments.firstIndex(of: "-ApassyFakeCore"),
           arguments.dropFirst(flag + 1).first == "YES" {
            let environment = process.environment
            let fake = FakeTransport(
                state: environment["APASSY_FAKE_STATE"].flatMap(Session.State.init(rawValue:)) ?? .noVault,
                questions: environment["APASSY_FAKE_QUESTION"].flatMap(FakeTransport.QuestionScript.init(rawValue:)),
                additionalVault: environment["APASSY_FAKE_MULTI_VAULT"] == "1" ? .unlocked : nil,
                devices: environment["APASSY_FAKE_DEVICES"].flatMap(FakeDevices.State.init(rawValue:)) ?? .both
            )
            if let remote = environment["APASSY_FAKE_REMOTE"].flatMap(FakeRemote.State.init(rawValue:)) {
                Task { await FakeRemote.install(remote, on: fake) }
            }
            return (fake, false)
        }
        let debug = true
        #else
        let debug = false
        #endif
        do {
            let configuration = try CoreConfiguration.forApp(
                debug: debug,
                release: Bundle.main.infoDictionary?["ApassyMacUI"] as? String,
                environment: debug ? process.environment : [:]
            )
            return (try FFITransport(configuration: configuration), configuration.usesTemporaryData)
        } catch {
            return (UnavailableTransport(), false)
        }
    }
}

private struct UnavailableTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }

    func call(_ request: CoreRequestBytes) async throws -> String {
        throw CoreError.transportFailed("The Apassy core is unavailable.")
    }
}
