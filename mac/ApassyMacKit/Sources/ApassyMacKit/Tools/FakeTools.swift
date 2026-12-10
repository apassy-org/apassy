import Foundation
import Synchronization

extension FakeTransport {
    // The Settings factory provides one Tools store per fake core.
    static let toolsHandlers: [String: Handler] = [:]

    public enum ToolsPreview: String, CaseIterable, Sendable {
        case available, connected, conflict, unavailable, unknown
    }

    public func configureToolsPreview(_ preview: ToolsPreview) {
        for (op, handler) in Self.makeToolsHandlers(preview) {
            register(op: op, handler: handler)
        }
        registerCallGate(op: "tools_trust") { fake, data in
            let identity = try JSONDecoder().decode(FakeToolsIdentity.self, from: data).identity
            guard identity == FakeTools.candidate.identity, fake.session.state == .unlocked else {
                return try fake.failure("changed", "The browser or vault changed. Try again.")
            }
            let revision = fake.syntheticSessionRevision
            guard try await Self.settingsCheck(fake, title: "Trust a browser profile") != nil else {
                return try fake.failure("cancelled", "The owner check stopped.")
            }
            guard revision == fake.syntheticSessionRevision else {
                return try fake.failure("changed", "The vault changed. Try again.")
            }
            return nil
        }
    }

    static func makeToolsHandlers(_ preview: ToolsPreview = .available) -> [String: Handler] {
        let state = Mutex(FakeTools(preview: preview))
        return [
            "tools": { fake, _ in try fake.success(state.withLock { $0.snapshot() }) },
            "tools_activity": { fake, _ in
                let unlocked = fake.session.state == .unlocked
                return try fake.success(state.withLock { $0.activity(unlocked: unlocked) })
            },
            "tools_autofill": { fake, _ in
                try fake.success(ToolsAutoFill(
                    state: state.withLock { $0.provider },
                    settingsURL: URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension")!
                ))
            },
            "tools_install_links": { fake, _ in
                guard state.withLock({ $0.installLinks() }) else {
                    return try fake.failure("conflict", "A command already exists at /fake/.local/bin/apassy.")
                }
                return try fake.success(EmptyResult())
            },
            "tools_end_sessions": { fake, _ in
                state.withLock { $0.sessions = 0 }
                fake.emit(topics: ["tools"])
                return try fake.success(EmptyResult())
            },
            "tools_browser_connect": { fake, _ in
                guard state.withLock({ $0.connect(true) }) else {
                    return try fake.failure("conflict", "A file already exists at /fake/Browser/NativeMessagingHosts/com.wydrox.apassy.json.")
                }
                return try fake.success(ToolsConnected(storeOpened: state.withLock { $0.preview == .connected }))
            },
            "tools_browser_open_store": { fake, _ in
                guard state.withLock({ $0.preview == .connected }) else {
                    return try fake.failure("unavailable", "Open https://chromewebstore.google.com/ in Helium and click Add to Chrome.")
                }
                return try fake.success(EmptyResult())
            },
            "tools_browser_disconnect": { fake, _ in
                guard state.withLock({ $0.connect(false) }) else {
                    return try fake.failure("conflict", "A file already exists at /fake/Browser/NativeMessagingHosts/com.wydrox.apassy.json.")
                }
                return try fake.success(EmptyResult())
            },
            "tools_trust": { fake, data in
                guard fake.session.state == .unlocked,
                      try JSONDecoder().decode(FakeToolsIdentity.self, from: data).identity == FakeTools.candidate.identity
                else { return try fake.failure("changed", "The browser or vault changed. Try again.") }
                state.withLock { $0.trusted = true }
                return try fake.success(EmptyResult())
            },
            "tools_remove_trust": { fake, _ in
                state.withLock { $0.trusted = false }
                return try fake.success(EmptyResult())
            },
        ]
    }
}

private struct FakeToolsIdentity: Decodable {
    let identity: ToolsSnapshot.Profile.Identity
}

private struct FakeTools {
    let preview: FakeTransport.ToolsPreview
    var cliInstalled = false
    var connected = false
    var trusted = false
    var sessions = 2

    init(preview: FakeTransport.ToolsPreview) {
        self.preview = preview
        if preview == .connected {
            cliInstalled = true
            connected = true
            trusted = true
        }
    }

    mutating func installLinks() -> Bool {
        guard preview != .conflict && preview != .unavailable else { return false }
        cliInstalled = true
        return true
    }

    mutating func connect(_ connected: Bool) -> Bool {
        guard preview != .conflict && preview != .unavailable else { return false }
        self.connected = connected
        return true
    }

    static let candidate = ToolsSnapshot.Profile(
        identity: .init(
            bundleID: "net.imput.helium", teamID: "SYNTHETIC", profileDir: "/fake/Helium",
            debugging: "pipe", unsafeSwitches: ["remote-debugging-pipe"]
        ),
        description: "Helium instance (data folder /fake/Helium)"
    )

    var provider: ToolsAutoFill.State {
        switch preview {
        case .available, .conflict: .off
        case .connected: .on
        case .unavailable: .absent
        case .unknown: .unknown
        }
    }

    func snapshot() -> ToolsSnapshot {
        let conflict = preview == .conflict
        let unavailable = preview == .unavailable
        let browser: ToolsSnapshot.Browser.State = unavailable ? .unavailable
            : conflict ? .conflict : connected ? .connected : .notConnected
        return ToolsSnapshot(
            cli: .init(
                installed: cliInstalled, path: unavailable ? nil : "/fake/.local/bin",
                canInstall: !cliInstalled && !conflict && !unavailable,
                conflict: conflict ? "/fake/.local/bin/apassy" : nil
            ),
            browserSetup: unavailable ? "Open the installed Apassy app to connect a browser." : nil,
            browsers: [
                .init(id: "helium", name: "Helium", state: browser, path: conflict
                    ? "/fake/Browser/NativeMessagingHosts/com.wydrox.apassy.json" : nil),
                .init(id: "brave", name: "Brave", state: .missing, path: nil),
            ],
            storeURL: URL(string: "https://chromewebstore.google.com/")!,
            canOpenStore: preview == .connected,
            oldChromium: conflict ? .init(
                text: "Chromium isn't supported on macOS; use Chrome, Brave, Edge, Arc, Vivaldi or Helium.",
                path: "/fake/Chromium/NativeMessagingHosts/com.wydrox.apassy.json", error: nil
            ) : nil,
            profiles: trusted ? [Self.candidate] : [],
            profilesUnavailable: preview == .unknown
        )
    }

    func activity(unlocked: Bool) -> ToolsActivity {
        ToolsActivity(
            cliSessions: unlocked && preview != .unavailable ? sessions : 0,
            cliProblem: nil, lastRequestSeconds: connected ? 90 : nil,
            browserProblem: preview == .unknown ? "The browser service cannot use its socket. Restart Apassy." : nil,
            untrusted: preview == .unavailable || trusted ? nil : Self.candidate, canTrust: unlocked
        )
    }
}
