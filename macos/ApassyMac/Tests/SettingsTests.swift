import XCTest

/// Settings (⌘,): each section, Touch ID, the passphrase, the backup, updates, Devices,
/// Apassy Connect, and the bouncer, through the models the sections use.
final class SettingsTests: ModelTestCase {
    override func setUp() async throws {
        try await super.setUp()
        try await openVault()
        // The Settings window appears.
        settings.visible = true
        await settings.reload(refresh: true)
    }

    func testEachSectionLoads() async throws {
        let data = try XCTUnwrap(settings.data)
        XCTAssertFalse(data.vaults.isEmpty)
        XCTAssertTrue(data.vaults.contains { $0.current })
        XCTAssertFalse(data.security.ownerFrequency.options.isEmpty)
        XCTAssertFalse(data.updates.version.isEmpty)
        let read = await lastCall("settings")
        XCTAssertEqual(read?["refresh"], true)

        let devices = DevicesModel(app: app, settings: settings)
        await devices.reload()
        XCTAssertNotNil(devices.data)
        XCTAssertNil(devices.failure)

        let connect = ConnectModel(app: app, start: false)
        await connect.reload()
        XCTAssertNotNil(connect.data)

        let bouncer = BouncerModel()
        bouncer.app = app
        await bouncer.reload()
        XCTAssertNotNil(bouncer.data)
        XCTAssertNil(bouncer.loadFailure)

        for section in SettingsModel.Section.allCases { settings.section = section }
        XCTAssertNil(settings.error)
    }

    func testSettingsForgetEverythingWhenTheVaultLocks() async throws {
        XCTAssertNotNil(settings.data)
        await app.runState("lock")
        XCTAssertNil(settings.data)
        await settings.reload()
        XCTAssertNil(settings.data, "a locked vault shows no settings")
    }

    func testTouchIDOnWithThePassphraseAndOff() async throws {
        XCTAssertEqual(settings.data?.security.touchId.on, false)
        // The setup sheet shows a wrong passphrase under its field.
        do {
            try await settings.attempt("touch_id_on", ["passphrase": "wrong"])
            XCTFail("Touch ID turned on with a wrong passphrase")
        } catch let error as BackendError {
            XCTAssertEqual(error.code, "wrong_passphrase")
        }
        XCTAssertNil(settings.error, "the sheet shows it, not the alert")
        try await settings.attempt("touch_id_on", ["passphrase": .string(DemoBackend.passphrase)])
        XCTAssertEqual(settings.data?.security.touchId.on, true)
        // The toggle off.
        let off = await settings.act("touch_id_off")
        XCTAssertTrue(off)
        XCTAssertEqual(settings.data?.security.touchId.on, false)
    }

    func testChangePassphrase() async throws {
        do {
            try await settings.attempt("change_passphrase", ["current": "wrong", "new": "a-new-demo-passphrase", "repeat": "a-new-demo-passphrase"])
            XCTFail("changed with a wrong passphrase")
        } catch let error as BackendError {
            XCTAssertEqual(error.code, "wrong_passphrase")
        }
        try await settings.attempt("change_passphrase", [
            "current": .string(DemoBackend.passphrase), "new": "a-new-demo-passphrase", "repeat": "a-new-demo-passphrase",
        ])
        XCTAssertNil(settings.error)
    }

    func testOwnerFrequencyAsksTheCheckInSettings() async throws {
        let ok = await settings.act("owner_frequency", ["policy": "15m"])
        XCTAssertTrue(ok)
        XCTAssertNotNil(app.windowOwnerCheck)
        await confirmOwnerCheck()
        try await until("the new value") { self.settings.data?.security.ownerFrequency.value == "15m" }
    }

    func testBackupAsksTheCheck() async throws {
        // "Back Up Now…" after the save panel picked the file.
        let ok = await settings.act("backup", ["path": "/Users/demo/Desktop/Personal.backup"])
        XCTAssertTrue(ok)
        XCTAssertTrue(app.state?.ownerCheck?.action.contains("backup") == true)
        await confirmOwnerCheck()
        XCTAssertNil(app.state?.ownerCheck)
        XCTAssertNil(settings.error)
    }

    func testUpdatesCheckNow() async throws {
        let ok = await settings.act("update_action", ["action": "check_now"])
        XCTAssertTrue(ok)
        XCTAssertEqual(settings.data?.updates.lastCheck, "Last check: just now")
        await settings.act("update_auto", ["check": false])
        XCTAssertEqual(settings.data?.updates.autoCheck, false)
    }

    func testAFailedActionShowsInTheSettingsAlert() async throws {
        let ok = await settings.act("vault_remove", ["id": "v1"])
        XCTAssertFalse(ok)
        XCTAssertEqual(settings.error?.code, "not_allowed")
        XCTAssertNil(app.error, "the main window's alert stays closed")
    }

    func testDevicesPairingFlowCompletes() async throws {
        let devices = DevicesModel(app: app, settings: settings)
        await devices.reload()
        let before = try XCTUnwrap(devices.data?.devices.count)
        // "Add a Device…", then iPhone.
        await devices.action("add")
        XCTAssertEqual(devices.data?.sheet?.kind, "choose")
        await devices.add("iphone")
        XCTAssertEqual(devices.data?.sheet?.step, "code")
        XCTAssertNotNil(devices.data?.sheet?.qr)
        // The iPhone scans the code and shows the words (the demo answers after 5 seconds).
        try await until("the words", timeout: 10) {
            Task { await devices.reload() }
            return devices.data?.sheet?.step == "words"
        }
        let asking = try XCTUnwrap(devices.data?.sheet?.asking)
        XCTAssertNotNil(asking.words)
        await devices.link("confirm", ["id": .number(Double(asking.id))])
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        try await until("the result") {
            Task { await devices.reload() }
            return devices.data?.sheet?.step == "result"
        }
        XCTAssertEqual(devices.data?.sheet?.good, true)
        XCTAssertEqual(devices.data?.devices.count, before + 1)
        await devices.closeSheet()
        XCTAssertNil(devices.data?.sheet)
        XCTAssertNil(settings.error)
    }

    func testAddingAMacGoesToConnect() async throws {
        let devices = DevicesModel(app: app, settings: settings)
        await devices.action("add")
        await devices.add("mac")
        XCTAssertEqual(settings.section, .connect)
        XCTAssertNil(settings.error)
        let sent = await lastCall("connect_act")
        XCTAssertEqual(sent?["action"], "add_device")
    }

    func testConnectCreateAccountAndRecover() async throws {
        let connect = ConnectModel(app: app, start: false)
        await connect.reload()
        // "Create Account…": the name, then the recovery code shown once.
        await connect.act("create")
        XCTAssertEqual(connect.data?.sheet?.kind, "create")
        do {
            try await connect.choose("go", ["name": " "])
            XCTFail("an account without a name")
        } catch let error as BackendError {
            XCTAssertEqual(error.code, "invalid_input")
        }
        try await connect.choose("go", ["name": "Ola"])
        XCTAssertEqual(connect.data?.sheet?.kind, "recovery")
        struct Words: Decodable, Sendable { var words: [String] }
        let words = try await app.call("connect_code", as: Words.self)
        XCTAssertFalse(words.words.isEmpty)
        try await connect.choose("cancel")
        XCTAssertNil(connect.data?.sheet)

        // "Recover an Account…" asks the owner check.
        await connect.act("recover")
        try await connect.choose("go", ["account_id": "acc_demoola234"])
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        await connect.reload()
        XCTAssertEqual(connect.data?.sheet?.kind, "recovery")
        try await connect.choose("cancel")

        await connect.act("sign_in")
        XCTAssertEqual(connect.data?.shown.kind, "account")
        XCTAssertNil(app.error)
    }

    func testBouncerActionsAndMyServer() async throws {
        let bouncer = BouncerModel()
        bouncer.app = app
        await bouncer.reload()
        await bouncer.act("bouncer_brain", ["action": "stop"])
        XCTAssertNil(bouncer.error)
        await bouncer.act("bouncer_promote")
        XCTAssertEqual(bouncer.error?.code, "invalid_input")
        bouncer.error = nil

        // "Use My Server": the commands, the address, the consent, then the check once the sheet is gone.
        await bouncer.openHosting()
        XCTAssertNotNil(bouncer.hosting)
        do {
            try await bouncer.continueHosting(address: "http://brain.example", token: "")
            XCTFail("an http address")
        } catch {}
        try await bouncer.continueHosting(address: "https://brain.example-tailnet.ts.net", token: "")
        XCTAssertNotNil(bouncer.hosting?.consent)
        bouncer.submitHosting = true
        bouncer.hosting = nil
        await bouncer.hostingClosed()
        let submitted = await lastCall("bouncer_hosting_submit")
        XCTAssertNotNil(submitted)
        XCTAssertNotNil(app.state?.ownerCheck)
        await confirmOwnerCheck()
        XCTAssertNil(bouncer.error)

        // A sheet closed without "Use My Server" ends the draft, with no check.
        await bouncer.openHosting()
        bouncer.hosting = nil
        await bouncer.hostingClosed()
        let closed = await lastCall("bouncer_hosting_close")
        XCTAssertNotNil(closed)
        XCTAssertNil(app.state?.ownerCheck)
    }
}
