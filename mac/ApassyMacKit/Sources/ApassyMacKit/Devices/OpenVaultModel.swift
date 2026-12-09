import Foundation
import Observation

@MainActor @Observable
public final class OpenVaultModel: OpenVaultPresenting {
    public struct Presentation: Identifiable, Equatable, Sendable {
        public let id = UUID()
        public let file: URL?
    }

    public private(set) var isAvailable = false
    public private(set) var presentation: Presentation?
    public private(set) var status: OpenVaultStatus?
    public private(set) var failure: DevicesFailure?
    public private(set) var busy = false
    public private(set) var selected: OpenVaultPlace?
    public private(set) var fileName: String?
    public private(set) var priorSession: Session?
    public private(set) var secretRevision = 0
    public let owner: DeviceFlowCheck

    public var allowsPassphraseCheck: Bool { priorSession?.state == .unlocked }
    public var name: String? { selected?.name ?? fileName }

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var currentAttempt: UInt64?
    @ObservationIgnored private var revision = 0
    @ObservationIgnored private var statusRead = 0
    @ObservationIgnored private var sessionDirty = false
    @ObservationIgnored private var expectsCheck = false
    @ObservationIgnored private var reloadTask: Task<Void, Never>?
    @ObservationIgnored private var scopedFile: URL?
    @ObservationIgnored private var pendingFile: URL?

    public init(core: MacCore) {
        self.core = core
        owner = DeviceFlowCheck(core: core)
    }

    public func probe() async {
        do {
            let _: OpenVaultStatus? = try await core.devicesSnapshot(.init(op: "open_status"))
            isAvailable = true
        } catch {
            if DevicesFailure.from(error).code == "unavailable" { isAvailable = false }
        }
    }

    public static func canPresent(otherSheet: Bool, unsavedEdits: Bool, sessionBusy: Bool) -> Bool {
        !otherSheet && !unsavedEdits && !sessionBusy
    }

    public func presentOpenVault(file: URL?) {
        guard isAvailable, presentation == nil else { return }
        presentation = Presentation(file: file)
    }

    public func begin(_ presentation: Presentation) async {
        guard self.presentation?.id == presentation.id, !busy, currentAttempt == nil else { return }
        busy = true
        let read = revision
        let session = try? await core.session()
        guard read == revision else { return }
        priorSession = session
        await start(file: presentation.file, revision: read)
    }

    /// The normal file command opens local files. The core alone identifies a
    /// synced copy, including one renamed to .db or moved outside iCloud Drive.
    public func openLocalFile(_ url: URL) async throws -> Bool {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let _: Session = try await core.devicesReply(.init(op: "vault_open", path: url.path))
            return true
        } catch let error as DevicesFailure where error.code == "synced_copy" {
            guard isAvailable else { throw error }
            presentOpenVault(file: url)
            return false
        }
    }

    public func chooseFile(_ url: URL) async {
        guard presentation != nil, !busy else { return }
        let oldAttempt = currentAttempt
        abandon(keepPresentation: true, cancel: false)
        busy = true
        let read = revision
        if let oldAttempt { await cancelAttempt(oldAttempt) }
        guard read == revision else { return }
        await start(file: url, revision: read)
    }

    private func start(file: URL?, revision read: Int) async {
        pendingFile = file
        fileName = file?.deletingPathExtension().lastPathComponent
        if let file, file.startAccessingSecurityScopedResource() { scopedFile = file }
        do {
            let value: AccountSyncAttempt = try await core.devicesReply(.init(op: "open_begin", file: file?.path))
            guard read == revision, presentation != nil else {
                await cancelAttempt(value.attempt)
                return
            }
            currentAttempt = value.attempt
            busy = false
            await refresh()
        } catch {
            guard read == revision, presentation != nil else { return }
            failure = .from(error)
            busy = false
            releaseFile()
        }
    }

    public func retry() async {
        guard presentation != nil, !busy else { return }
        let file = pendingFile
        if let currentAttempt {
            abandon(keepPresentation: true, cancel: false)
            busy = true
            let read = revision
            await cancelAttempt(currentAttempt)
            guard read == revision else { return }
            await start(file: file, revision: read)
        } else {
            failure = nil
            busy = true
            await start(file: file, revision: revision)
        }
    }

    public func choose(_ place: OpenVaultPlace) async {
        guard !busy, status?.step == "choose", status?.places.contains(place) == true,
              ["ready", "here"].contains(place.state) else { return }
        selected = place
        await run("open_choose", id: place.id)
    }

    public func openAccount() async { await run("open_account") }

    public func confirm() async {
        guard status?.step == "confirm" else { return }
        await run("open_confirm", ownerCheck: true)
    }

    public func submit(_ passphrase: VaultPassphrase, revision: Int) async {
        guard status?.step == "passphrase", secretRevision == revision, !sessionDirty else { return }
        secretRevision += 1
        await run("open_passphrase", passphrase: passphrase)
    }

    private func run(
        _ op: String, id: String? = nil, passphrase: VaultPassphrase? = nil, ownerCheck: Bool = false
    ) async {
        guard let currentAttempt, !busy, !sessionDirty else { return }
        let read = revision
        busy = true
        failure = nil
        expectsCheck = ownerCheck
        do {
            let _: EmptyResult = try await core.devicesReply(
                .init(op: op, id: id, attempt: currentAttempt), passphrase: passphrase
            )
            guard read == revision else { return }
            busy = false
            await refresh()
        } catch {
            guard read == revision else { return }
            failure = .from(error)
            secretRevision += 1
            busy = false
            expectsCheck = false
            owner.end()
        }
    }

    func receive(_ event: CoreEvent) {
        let sessionChanged = event.topics.contains("session")
        guard sessionChanged || event.topics.contains("sync") || event.topics.contains("connect") else { return }
        if sessionChanged, presentation != nil {
            sessionDirty = true
            secretRevision += 1
        }
        reloadTask?.cancel()
        reloadTask = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            if self.presentation == nil {
                if !self.isAvailable { await self.probe() }
                return
            }
            await self.refresh()
            if self.sessionDirty, let original = self.priorSession,
               let session = try? await self.core.session(), !Task.isCancelled {
                if self.status?.step != "done",
                   session.state != original.state || session.vault != original.vault {
                    self.close()
                }
                self.sessionDirty = false
            }
        }
    }

    public func refresh() async {
        guard let currentAttempt else { return }
        let read = revision
        statusRead += 1
        let sequence = statusRead
        do {
            let value: OpenVaultStatus? = try await core.devicesSnapshot(.init(op: "open_status"))
            guard read == revision, sequence == statusRead, !Task.isCancelled, let value, value.attempt == currentAttempt else { return }
            status = value
            if value.step != "confirm" { expectsCheck = false; owner.end() }
            if let error = value.error {
                failure = .init(code: error.code, message: error.text)
                secretRevision += 1
            }
            if value.step == "done" || value.step == "failed" { releaseFile() }
        } catch {
            if read == revision, sequence == statusRead, !Task.isCancelled {
                failure = .from(error)
                secretRevision += 1
            }
        }
    }

    func receiveCheck(_ event: OwnerCheckEvent) async {
        if case .check(let check) = event, !allowsPassphraseCheck, check.method == .passphrase {
            await owner.receive(event, accepts: false)
            return
        }
        let matches: Bool
        if case .check(let check) = event { matches = check.attempt == currentAttempt }
        else { matches = true }
        await owner.receive(event, accepts: presentation != nil && expectsCheck && !sessionDirty && matches)
    }

    public func close() { abandon(keepPresentation: false) }

    private func abandon(keepPresentation: Bool, cancel: Bool = true) {
        let attempt = currentAttempt
        let completed = status?.step == "done"
        revision += 1
        secretRevision += 1
        reloadTask?.cancel()
        currentAttempt = nil
        sessionDirty = false
        expectsCheck = false
        owner.end()
        status = nil
        failure = nil
        busy = false
        selected = nil
        pendingFile = nil
        fileName = nil
        releaseFile()
        if !keepPresentation {
            presentation = nil
            priorSession = nil
        }
        if cancel, !completed, let attempt { Task { await cancelAttempt(attempt) } }
    }

    private func cancelAttempt(_ attempt: UInt64) async {
        let _: EmptyResult? = try? await core.devicesReply(.init(op: "open_cancel", attempt: attempt))
    }

    private func releaseFile() {
        scopedFile?.stopAccessingSecurityScopedResource()
        scopedFile = nil
    }
}
