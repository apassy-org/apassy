// iCloud Drive and the vault service of the iPhone are not built for watchOS: the Apple Watch
// uses WatchCoreService (ADR 0039).
#if !os(watchOS)
import ApassyVaultKit
import CryptoKit
import Darwin
import Foundation

/// A short lock guards only local publication and session changes. Provider access
/// and downloads never hold it, so lock and suspend can stop a pending transfer.
final class ICloudSession: @unchecked Sendable {
    private let lock = NSLock()
    private var epoch: UInt64 = 0
    func invalidate() { lock.withLock { epoch &+= 1 } }
    func capture() -> UInt64 { lock.withLock { epoch } }
    func check(_ expected: UInt64) throws {
        try lock.withLock {
            guard expected == epoch else { throw VaultError(.cancelled, "The vault session changed. Try sync again.") }
        }
        try Task.checkCancellation()
    }
    func authorize(_ expected: UInt64, _ operation: @Sendable () throws -> Void) throws {
        try lock.withLock {
            guard expected == epoch else { throw VaultError(.cancelled, "The vault session changed. Try sync again.") }
            try Task.checkCancellation()
            try operation()
        }
    }
}

struct ICloudPrepared: Decodable, Sendable {
    var token: String
    var inputSHA256: String
    var outputSHA256: String?
    var writeRequired: Bool
    var rekeyed: Bool
    enum CodingKeys: String, CodingKey {
        case token, rekeyed
        case inputSHA256 = "input_sha256", outputSHA256 = "output_sha256"
        case writeRequired = "write_required"
    }
}

struct ICloudFirstCopy: Decodable, Sendable {
    var token: String
    var outputSHA256: String
    enum CodingKeys: String, CodingKey {
        case token
        case outputSHA256 = "output_sha256"
    }
}

/// This actor serializes complete cloud transfers, not just their individual steps.
/// Each transfer owns a private directory and the provider does not see plaintext.
actor ICloudVaultTransfer {
    typealias Prepare = @Sendable (String, URL, URL, String?) async throws -> ICloudPrepared
    typealias Complete = @Sendable (String, String) async throws -> SyncStatus
    private let directory: URL
    private let bookmarks: URL
    private let recovery: URL
    private let files: any ICloudFileAccess
    private let session: ICloudSession
    private var occupied = false
    private var waiting: [CheckedContinuation<Void, Never>] = []
    private var statuses: [String: SyncStatus] = [:]
    private var inputHashes: [String: String] = [:]

    init(directory: URL, files: any ICloudFileAccess, session: ICloudSession) {
        self.directory = directory.appendingPathComponent("icloud-transfer", isDirectory: true)
        self.bookmarks = directory.appendingPathComponent("icloud-bookmarks", isDirectory: true)
        self.recovery = directory.appendingPathComponent("icloud-recovery", isDirectory: true)
        self.files = files
        self.session = session
    }

    private func enter() async {
        if occupied { await withCheckedContinuation { waiting.append($0) } }
        else { occupied = true }
    }
    private func leave() {
        if waiting.isEmpty { occupied = false }
        else { waiting.removeFirst().resume() }
    }

    private func folder() throws -> URL {
        let folder = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        var mutable = folder
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try mutable.setResourceValues(values)
        #if os(iOS)
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: folder.path)
        #endif
        return folder
    }

    private func bookmarkPath(_ id: String) -> URL {
        let key = SHA256.hash(data: Data(id.utf8)).map { String(format: "%02x", $0) }.joined()
        return bookmarks.appendingPathComponent(key)
    }

    /// Retain ciphertext independently of provider version housekeeping. A failed
    /// archive prevents publication/resolution; retries reuse verified copies.
    private func archive(id: String, snapshots: [ICloudConflictSnapshot]) throws {
        let key = SHA256.hash(data: Data(id.utf8)).map { String(format: "%02x", $0) }.joined()
        let archive = recovery.appendingPathComponent(key, isDirectory: true)
        for folder in [recovery, archive] {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            var mutable = folder
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try mutable.setResourceValues(values)
            #if os(iOS)
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: folder.path)
            #endif
        }
        for snapshot in snapshots {
            let destination = archive.appendingPathComponent(snapshot.sha256 + ".apassy")
            if !FileManager.default.fileExists(atPath: destination.path) {
                let staging = archive.appendingPathComponent(UUID().uuidString)
                defer { try? FileManager.default.removeItem(at: staging) }
                try CoordinatedICloudFileAccess.copySnapshot(from: snapshot.url, to: staging)
                guard try CoordinatedICloudFileAccess.hash(staging) == snapshot.sha256 else {
                    throw VaultError(.damaged, "The encrypted recovery copy did not pass its check.")
                }
                try FileManager.default.moveItem(at: staging, to: destination)
            }
            guard try CoordinatedICloudFileAccess.hash(destination) == snapshot.sha256 else {
                throw VaultError(.damaged, "The encrypted recovery copy did not pass its check.")
            }
        }
        // Flush directory entries too, before resolving a provider version.
        for folder in [archive, recovery, recovery.deletingLastPathComponent()] {
            let descriptor = Darwin.open(folder.path, O_RDONLY | O_DIRECTORY)
            guard descriptor >= 0 else { throw VaultError(.io, "The encrypted recovery copies could not be saved.") }
            let result = Darwin.fsync(descriptor)
            Darwin.close(descriptor)
            guard result == 0 else { throw VaultError(.io, "The encrypted recovery copies could not be saved.") }
        }
    }
    private func saveBookmark(_ data: Data, id: String) throws {
        try FileManager.default.createDirectory(at: bookmarks, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        try data.write(to: bookmarkPath(id), options: .atomic)
        try protect(bookmarkPath(id))
    }
    private func url(_ id: String) throws -> URL {
        do { return try files.resolveBookmark(Data(contentsOf: bookmarkPath(id))) }
        catch { throw VaultError(.io, "Select the iCloud vault file again to connect it.") }
    }
    func remove(_ id: String) {
        try? FileManager.default.removeItem(at: bookmarkPath(id))
        try? FileManager.default.removeItem(at: destinationPath(id))
        statuses[id] = nil
        inputHashes[id] = nil
    }

    func importVault(url: URL, name: String, passphrase: String, epoch: UInt64,
        importer: @Sendable (URL, String, String) async throws -> VaultEntry,
        rollback: @Sendable (String) async -> Void) async throws -> VaultEntry {
        await enter()
        defer { leave() }
        try session.check(epoch)
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let input = folder.appendingPathComponent("input")
        let bookmark = try await Task.detached { [files] in
            let data = try files.makeBookmark(for: url)
            try files.snapshot(from: url, to: input)
            return data
        }.value
        try session.check(epoch)
        let vault = try await importer(input, name, passphrase)
        do {
            // Commit only after Rust authenticated the selected encrypted document.
            try saveBookmark(bookmark, id: vault.id)
            statuses[vault.id] = nil
            inputHashes[vault.id] = nil
            try session.check(epoch)
        } catch {
            remove(vault.id)
            await rollback(vault.id)
            throw error
        }
        return vault
    }

    // MARK: The first iCloud file of a vault that is only on this iPhone

    /// Where the first file of a vault goes. It is on disk before the file is, so a try that a
    /// crash ended goes on in the same folder and finds its own file there.
    private struct Destination: Codable {
        var folder: Data
        var name: String
    }

    private func destinationPath(_ id: String) -> URL {
        bookmarkPath(id).appendingPathExtension("destination")
    }

    private func destination(_ id: String) -> Destination? {
        (try? Data(contentsOf: destinationPath(id))).flatMap { try? JSONDecoder().decode(Destination.self, from: $0) }
    }

    func hasDestination(_ id: String) -> Bool { destination(id) != nil }

    /// "Personal.apassy", then "Personal 2.apassy". The name of a vault can hold characters that a
    /// file name cannot.
    static func fileName(_ name: String, attempt: Int) -> String {
        let clean = String(name.map { "/:\\".contains($0) ? "-" : $0 })
            .trimmingCharacters(in: .whitespacesAndNewlines.union(CharacterSet(charactersIn: ".")))
        return (clean.isEmpty ? "Vault" : clean) + (attempt == 1 ? "" : " \(attempt)") + ".apassy"
    }

    static let maximumNames = 50

    /// Write the vault to a new file in `folder`, or in the folder of an earlier try. A file with
    /// the name that holds this vault under this key merges (`attach`); another file is left alone
    /// and the next name is tried. The vault stays a local one until `complete`.
    func publishNew(id: String, name: String, folder: URL?, epoch: UInt64,
        prepare: @Sendable (URL) async throws -> ICloudFirstCopy,
        attach: @Sendable (URL, URL) async throws -> ICloudPrepared,
        complete: @Sendable (String) async throws -> SyncStatus) async throws -> SyncStatus {
        await enter()
        defer { leave() }
        try session.check(epoch)
        let target: Destination
        if let folder {
            let bookmark = try await Task.detached { [files] in try files.makeFolderBookmark(for: folder) }.value
            target = Destination(folder: bookmark, name: name)
        } else if let earlier = destination(id) {
            target = earlier
        } else {
            throw VaultError(.invalidInput, "Select a folder in iCloud Drive.")
        }
        let place: URL
        do { place = try files.resolveBookmark(target.folder) }
        catch {
            try? FileManager.default.removeItem(at: destinationPath(id))
            throw VaultError(.io, "Select the folder in iCloud Drive again.")
        }
        try saveDestination(target, id: id)

        var attempt = 1
        var changes = 0
        while attempt <= Self.maximumNames {
            try session.check(epoch)
            let fileName = Self.fileName(target.name, attempt: attempt)
            let work = try self.folder()
            defer { try? FileManager.default.removeItem(at: work) }
            let output = work.appendingPathComponent("output")
            let token: String
            let expected: String
            switch try await existing(fileName, in: place, work: work) {
            case .taken:
                attempt += 1
                continue
            case .free:
                let copy = try await prepare(output)
                try session.check(epoch)
                let written = try await Task.detached { [files, session] in
                    try files.publishNew(from: output, named: fileName, in: place, outputHash: copy.outputSHA256,
                        authorize: { operation in try session.authorize(epoch, operation) })
                }.value
                // Another file took the name meanwhile: look at it.
                guard written else { continue }
                (token, expected) = (copy.token, copy.outputSHA256)
            case .file(let provider, let input):
                let prepared: ICloudPrepared
                do { prepared = try await attach(input, output) }
                catch let error as VaultError where error.code == .occupied {
                    attempt += 1
                    continue
                }
                try session.check(epoch)
                guard try CoordinatedICloudFileAccess.hash(input) == prepared.inputSHA256 else {
                    throw VaultError(.damaged, "The encrypted input file did not pass its check.")
                }
                if prepared.writeRequired {
                    guard let outputHash = prepared.outputSHA256 else {
                        throw VaultError(.damaged, "The encrypted output file has no check value.")
                    }
                    // The file holds this vault, and the output holds everything of the file.
                    let written = try await Task.detached { [files, session] in
                        try files.publish(from: output, to: provider, expectedInputHash: prepared.inputSHA256,
                            outputHash: outputHash,
                            authorize: { operation in try session.authorize(epoch, operation) })
                    }.value
                    guard written else {
                        changes += 1
                        guard changes < 3 else {
                            throw VaultError(.busy, "The iCloud file changed. Try again.")
                        }
                        continue
                    }
                }
                (token, expected) = (prepared.token, prepared.outputSHA256 ?? prepared.inputSHA256)
            }
            try session.check(epoch)
            // Read the file back through its own bookmark, as every later sync does.
            let check = work.appendingPathComponent("check")
            let bookmark = try await Task.detached { [files] in
                guard let bookmark = try files.makeBookmark(named: fileName, in: place) else {
                    throw VaultError(.io, "The iCloud file is not there any more. Try again.")
                }
                try files.snapshot(from: files.resolveBookmark(bookmark), to: check)
                return bookmark
            }.value
            guard try CoordinatedICloudFileAccess.hash(check) == expected else {
                throw VaultError(.busy, "The iCloud file changed. Try again.")
            }
            try session.check(epoch)
            // Before the vault becomes an iCloud vault, so it never is one without its file.
            try saveBookmark(bookmark, id: id)
            var status = try await complete(token)
            try? FileManager.default.removeItem(at: destinationPath(id))
            status.message = status.state == .pending
                ? "Saved to the iCloud file. New local changes need sync."
                : "Saved to the iCloud file."
            statuses[id] = status
            inputHashes[id] = expected
            return status
        }
        throw VaultError(.io, "The folder has too many files with this name. Select another folder.")
    }

    private func saveDestination(_ target: Destination, id: String) throws {
        try FileManager.default.createDirectory(at: bookmarks, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        let path = destinationPath(id)
        try JSONEncoder().encode(target).write(to: path, options: .atomic)
        try protect(path)
    }

    private enum Existing {
        case free
        /// Something that is no vault file.
        case taken
        case file(URL, input: URL)
    }

    private func existing(_ name: String, in place: URL, work: URL) async throws -> Existing {
        let input = work.appendingPathComponent("input")
        return try await Task.detached { [files] in
            do {
                guard let bookmark = try files.makeBookmark(named: name, in: place) else { return .free }
                let provider = try files.resolveBookmark(bookmark)
                try files.snapshot(from: provider, to: input)
                return .file(provider, input: input)
            } catch let error as VaultError where error.code == .invalidInput || error.code == .tooLarge {
                return .taken
            }
        }.value
    }

    func reconnect(url: URL, id: String, epoch: UInt64, prepare: Prepare) async throws {
        await enter()
        defer { leave() }
        try session.check(epoch)
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let input = folder.appendingPathComponent("input")
        let output = folder.appendingPathComponent("output")
        let bookmark = try await Task.detached { [files] in
            let data = try files.makeBookmark(for: url)
            try files.snapshot(from: url, to: input)
            return data
        }.value
        try session.check(epoch)
        _ = try await prepare(id, input, output, nil)
        try session.check(epoch)
        try saveBookmark(bookmark, id: id)
        statuses[id] = nil
        inputHashes[id] = nil
    }

    func status(_ id: String) -> SyncStatus {
        statuses[id] ?? SyncStatus(enabled: true, state: .never, message: "The iCloud file needs sync.",
                                  version: 0, lastSyncAt: nil, pushed: false, merged: nil)
    }

    private enum SnapshotSource {
        case conflictCopy, currentFile

        var unsupportedFormatMessage: String {
            switch self {
            case .conflictCopy:
                "An iCloud conflict copy uses an unsupported or inconsistent vault format. Sync stopped; all iCloud versions are kept."
            case .currentFile:
                "The current iCloud file uses an unsupported or inconsistent vault format. Sync stopped; all iCloud versions are kept."
            }
        }
    }

    private func prepareForSync(id: String, input: URL, output: URL, passphrase: String?,
                                source: SnapshotSource, prepare: Prepare) async throws -> ICloudPrepared {
        do {
            return try await prepare(id, input, output, passphrase)
        } catch let error as VaultError where error.code == .unsupportedSchema {
            throw VaultError(error.code, source.unsupportedFormatMessage, rekeyed: error.rekeyed)
        }
    }

    func sync(id: String, passphrase: String?, epoch: UInt64, prepare: Prepare,
              complete: Complete) async throws -> PassphraseChange {
        await enter()
        defer { leave() }
        var rekeyed = false
        do {
            for _ in 0..<3 {
                try session.check(epoch)
                let folder = try folder()
                defer { try? FileManager.default.removeItem(at: folder) }
                let input = folder.appendingPathComponent("input")
                let output = folder.appendingPathComponent("output")
                let provider = try url(id)
                let conflicts = try await Task.detached { [files] in
                    try files.snapshotForSync(from: provider, to: input)
                }.value
                try session.check(epoch)
                // Prepare authenticates identity, epoch and content in Rust and
                // merges locally. Never resolve a version after hash checks alone.
                for (index, conflict) in conflicts.enumerated() {
                    let conflictOutput = folder.appendingPathComponent("merged-conflict-\(index)")
                    let merged: ICloudPrepared
                    do {
                        // An older conflict may still use the current local key,
                        // while the provider current copy uses a new passphrase.
                        merged = try await prepareForSync(id: id, input: conflict.url, output: conflictOutput,
                            passphrase: nil, source: .conflictCopy, prepare: prepare)
                    } catch let error as VaultError where error.code == .needsPassphrase && passphrase != nil {
                        try session.check(epoch)
                        merged = try await prepareForSync(id: id, input: conflict.url, output: conflictOutput,
                            passphrase: passphrase, source: .conflictCopy, prepare: prepare)
                    }
                    rekeyed = rekeyed || merged.rekeyed
                    try session.check(epoch)
                    guard merged.inputSHA256 == conflict.sha256,
                          try CoordinatedICloudFileAccess.hash(conflict.url) == conflict.sha256 else {
                        throw VaultError(.damaged, "The encrypted conflict version did not pass its check.")
                    }
                    // Only the final prepare's output is published.
                    if FileManager.default.fileExists(atPath: conflictOutput.path) {
                        try FileManager.default.removeItem(at: conflictOutput)
                    }
                }
                // Prepare current LAST so its token/output includes every merge.
                let prepared = try await prepareForSync(id: id, input: input, output: output,
                    passphrase: passphrase, source: .currentFile, prepare: prepare)
                rekeyed = rekeyed || prepared.rekeyed
                try session.check(epoch)
                // Trust neither the input path nor an unverified Rust output hash.
                guard try CoordinatedICloudFileAccess.hash(input) == prepared.inputSHA256 else {
                    throw VaultError(.damaged, "The encrypted input file did not pass its check.")
                }
                if !conflicts.isEmpty {
                    try archive(id: id, snapshots: conflicts + [ICloudConflictSnapshot(url: input, sha256: prepared.inputSHA256)])
                    try session.check(epoch)
                }
                if prepared.writeRequired || !conflicts.isEmpty {
                    guard let outputHash = prepared.writeRequired ? prepared.outputSHA256 : prepared.inputSHA256 else {
                        throw VaultError(.damaged, "The encrypted output file has no check value.")
                    }
                    let publication = prepared.writeRequired ? output : input
                    guard try CoordinatedICloudFileAccess.hash(publication) == outputHash else {
                        throw VaultError(.damaged, "The encrypted output file did not pass its check.")
                    }
                    try protect(publication)
                    let didWrite = try await Task.detached { [files, session] in
                        try files.publishForSync(from: publication, to: provider, expectedInputHash: prepared.inputSHA256,
                            expectedConflictHashes: conflicts.map(\.sha256), outputHash: outputHash, authorize: { operation in
                                try session.authorize(epoch, operation)
                            })
                    }.value
                    if !didWrite { continue }
                } else {
                    // No output does not mean the input still exists. Validate a fresh
                    // coordinated snapshot before the core can mark the transfer done.
                    let checkFolder = try self.folder()
                    defer { try? FileManager.default.removeItem(at: checkFolder) }
                    let check = checkFolder.appendingPathComponent("input")
                    try await Task.detached { [files] in try files.snapshot(from: provider, to: check) }.value
                    if try CoordinatedICloudFileAccess.hash(check) != prepared.inputSHA256 { continue }
                }
                try session.check(epoch)
                // Atomic replacement can change the file identity used by bookmarks.
                // Rust already authenticated this document before any bookmark update.
                let refreshed = try await Task.detached { [files] in
                    try files.makeBookmark(for: provider)
                }.value
                try session.check(epoch)
                try saveBookmark(refreshed, id: id)
                var result = try await complete(id, prepared.token)
                try session.check(epoch)
                result.message = result.state == .pending
                    ? "Saved to the iCloud file. New local changes need sync."
                    : "Saved to the iCloud file."
                statuses[id] = result
                inputHashes[id] = prepared.outputSHA256 ?? prepared.inputSHA256
                return PassphraseChange(status: result, rekeyed: rekeyed)
            }
            throw VaultError(.busy, "The iCloud file changed during sync. Try again.")
        } catch {
            rekeyed = rekeyed || (error as? VaultError)?.rekeyed == true
            let code = (error as? VaultError)?.code
            let state: SyncStatus.State
            switch code {
            case .needsPassphrase: state = .needsPassphrase
            case .damaged: state = .damaged
            case .staleCopy: state = .staleCopy
            case .forkedCopy: state = .forkedCopy
            case .busy: state = .busy
            case .conflict, .safetyMismatch, .invalidInput, .unsupportedSchema: state = .error
            default: state = .offline
            }
            statuses[id] = SyncStatus(enabled: true, state: state,
                message: (error as? VaultError)?.message ?? "iCloud is not available. Your local vault remains available.",
                version: 0, lastSyncAt: statuses[id]?.lastSyncAt, pushed: false, merged: nil)
            // Rekey is a local change even when the provider write fails. The app
            // must replace its biometric key with the accepted passphrase.
            if passphrase != nil, rekeyed { return PassphraseChange(status: status(id), rekeyed: true) }
            throw error
        }
    }

    func wait(id: String, timeout: Int, epoch: UInt64) async throws -> Bool {
        // Always yield for at least one second. The app's repeated wait loop must not spin.
        try await Task.sleep(for: .seconds(max(1, min(timeout, 5))))
        await enter()
        defer { leave() }
        try session.check(epoch)
        // New local changes, or a sync that failed (a push 2 s after a save runs outside the
        // loop): the iCloud file does not change for them, so sync again. The loop backs off
        // when the sync fails again.
        if let state = statuses[id]?.state, state != .ok { return true }
        let provider = try url(id)
        let previousHash = inputHashes[id]
        let changed = try await Task.detached { [files] in
            try files.hasChanged(at: provider, previousHash: previousHash)
        }.value
        try session.check(epoch)
        return changed
    }
}
#endif
