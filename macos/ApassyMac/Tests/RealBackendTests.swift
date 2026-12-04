#if APASSY_FFI && APASSY_DEV_CORE
import AppKit
import XCTest

/// The owner's main path on the real Rust backend (a dev build linked into the tests, as
/// `scripts/build-mac-native.sh` with `APASSY_CORE_PROFILE=dev` makes it): create a vault,
/// add a login as New Credential does, reveal it through the owner check, edit it, lock,
/// and unlock with a wrong then the right passphrase. Synthetic data in a new 0700 folder
/// (`HOME` and `APASSY_DEBUG_DATA_DIR`), never the owner's: the backend starts once per
/// test process, so this is one test.
@MainActor
final class RealBackendTests: XCTestCase {
    private static let passphrase = "real-backend-test-not-secret-1"

    func testTheOwnerPathOnTheRealBackend() async throws {
        // A short path: the owner socket lives under it.
        var template = Array("/tmp/apassy-test-XXXXXX".utf8CString)
        let root = try XCTUnwrap(template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress) }.map { String(cString: $0) })
        defer { try? FileManager.default.removeItem(atPath: root) }
        for dir in ["home", "data"] {
            try FileManager.default.createDirectory(atPath: "\(root)/\(dir)", withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }
        let oldHome = ProcessInfo.processInfo.environment["HOME"]
        setenv("HOME", "\(root)/home", 1)
        setenv("APASSY_DEBUG_DATA_DIR", "\(root)/data", 1)
        defer {
            if let oldHome { setenv("HOME", oldHome, 1) }
            unsetenv("APASSY_DEBUG_DATA_DIR")
        }

        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        let app = AppModel(demo: false)
        let backend = try XCTUnwrap(FFIBackend { [weak app] in
            Task { @MainActor in await app?.refreshState() }
        })
        app.start(with: backend)
        defer { app.stop() }
        func until(_ what: String, _ condition: () -> Bool) async throws {
            let end = Date.now.addingTimeInterval(20)
            while !condition() {
                guard Date.now < end else {
                    XCTFail("Timed out waiting for \(what)")
                    throw CancellationError()
                }
                try await Task.sleep(for: .milliseconds(100))
                await app.refreshState()
            }
        }
        func passOwnerCheck() async throws {
            await app.runState("owner_check_passphrase", ["passphrase": .string(Self.passphrase)])
            try await until("the owner check passes") { app.state?.ownerCheck == nil }
        }

        try await until("the backend") { app.state != nil }
        XCTAssertEqual(app.state?.hasVault, false)
        let created = await app.runState("create", [
            "name": "Test", "passphrase": .string(Self.passphrase), "repeat": .string(Self.passphrase), "sync_folder": "",
        ])
        XCTAssertTrue(created, app.error?.message ?? "")
        try await until("the vault opens") { app.isOpen }

        // New Credential, the login route, with the keys of `new_form`.
        let vault = app.vault
        let newForm = await vault.newForm(kind: "login")
        let form = try XCTUnwrap(newForm)
        var request: [String: JSONValue] = [
            "kind": "login", "name": "Synthetic Login", "service": "", "project": "", "notes": "", "otp": "", "folder": nil,
            "username": "owner@example.invalid", "website": "https://login.example.invalid",
        ]
        for secret in form.secrets { request[secret.key] = "not-a-real-password-1" }
        try await vault.addItem(request)
        let id = try XCTUnwrap(vault.selection.first)
        try await until("its detail") { vault.detail?.id == id }
        XCTAssertNil(vault.detail?.secrets.first?.value)

        // Reveal: the owner check, a wrong passphrase, then the right one.
        await vault.toggleReveal(vault.detail!)
        try await until("the owner check") { app.state?.ownerCheck != nil }
        XCTAssertNotNil(app.windowOwnerCheck)
        await app.runState("owner_check_passphrase", ["passphrase": "wrong"])
        try await until("its message") { app.state?.ownerCheck?.message != nil && app.state?.ownerCheck?.running == nil }
        try await passOwnerCheck()
        try await until("the value") { vault.detail?.secrets.first?.value != nil }
        XCTAssertEqual(vault.detail?.secrets.first?.value, "not-a-real-password-1")

        // A cancelled check shows nothing.
        await vault.toggleReveal(vault.detail!)
        try await until("hidden") { vault.detail?.revealed == false }
        await vault.copy(vault.detail!, field: vault.detail!.secrets[0].name)
        try await until("the copy's check") { app.state?.ownerCheck != nil }
        await app.runState("owner_check_cancel")
        try await until("cancelled") { app.state?.ownerCheck == nil }
        XCTAssertNil(app.error)

        // Edit and save, as the edit sheet sends it.
        await vault.openEdit(id)
        let edit = try XCTUnwrap(vault.editing)
        var save: [String: JSONValue] = [
            "id": JSONValue(edit.id), "revision": JSONValue(edit.revision), "name": "Synthetic Login 2",
            "service": .string(edit.service), "project": .string(edit.project), "notes": "Edited.",
            "details": .array(edit.details.map { ["label": .string($0.label), "value": .string($0.value), "hidden": .bool($0.hidden), "stored": JSONValue($0.stored)] }),
            "detail_secrets": .array(edit.details.map { _ in "" }),
        ]
        for field in edit.fields { save[field.key] = .string(field.value) }
        for secret in edit.secrets { save[secret.key] = "" }
        try await vault.save(save)
        XCTAssertNil(vault.editing)
        try await until("the new name") { vault.detail?.name == "Synthetic Login 2" }
        XCTAssertEqual(vault.detail?.notes, "Edited.")

        // A folder, and the login moved into it with Undo.
        try await vault.createFolder(named: "Synthetic", in: nil)
        guard case .folder(let folder)? = app.place else { return XCTFail("the new folder shows") }
        app.place = .allCredentials
        let undo = UndoManager()
        vault.undoManager = undo
        await vault.changeFolders(.init(mode: .move, ids: [id]), to: folder)
        XCTAssertEqual(vault.row(id)?.folders, [folder])
        try await until("the undo") { undo.canUndo }

        // Lock: every area forgets; a wrong passphrase, then the right one.
        await app.runState("lock")
        XCTAssertEqual(app.state?.locked, true)
        XCTAssertTrue(vault.listing.items.isEmpty)
        XCTAssertNil(vault.detail)
        let wrong = await app.runState("unlock", ["passphrase": "wrong passphrase"])
        XCTAssertFalse(wrong)
        XCTAssertNotNil(app.error)
        app.error = nil
        let opened = await app.runState("unlock", ["passphrase": .string(Self.passphrase)])
        XCTAssertTrue(opened, app.error?.message ?? "")
        try await until("the list") { vault.row(id) != nil }
        XCTAssertEqual(vault.row(id)?.name, "Synthetic Login 2")
        await app.runState("lock")
    }
}
#endif
