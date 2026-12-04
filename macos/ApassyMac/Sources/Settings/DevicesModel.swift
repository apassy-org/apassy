import Foundation
import Observation

/// Settings › Devices: its data, read from the backend (`src/desktop/headless/devices.rs`)
/// while the pane shows and again after each change. The flows (pairing, relay sync, the
/// questions team) run in the backend; `data.sheet` says which step to draw.
@MainActor
@Observable
final class DevicesModel {
    @ObservationIgnored unowned let app: AppModel
    @ObservationIgnored unowned let settings: SettingsModel
    private(set) var data: DevicesData?
    private(set) var failure: BackendError?
    @ObservationIgnored private var reloading = false
    @ObservationIgnored private var reloadAgain = false

    init(app: AppModel, settings: SettingsModel) {
        self.app = app
        self.settings = settings
    }

    /// Read `devices` again; a read that comes while one runs reads once more after it.
    func reload() async {
        guard app.isOpen else {
            data = nil
            return
        }
        if reloading {
            reloadAgain = true
            return
        }
        reloading = true
        defer { reloading = false }
        repeat {
            reloadAgain = false
            do {
                data = try await app.call("devices")
                failure = nil
            } catch let error as BackendError {
                failure = error
            } catch {
                failure = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
            }
        } while reloadAgain
    }

    /// An action that answers the new `state`. A failure shows in the alert of Settings.
    func act(_ method: String, _ fields: [String: JSONValue] = [:]) async {
        do {
            let new: BackendState = try await app.call(method, fields)
            app.apply(new)
        } catch let failure as BackendError {
            settings.error = failure
        } catch {
            settings.error = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
        }
        await reload()
    }

    /// Step 1 of "Add a Device" chose a kind. A Mac of an Apassy Connect account joins
    /// the account: its code comes from "Add a Device…" of Settings › Connect.
    func add(_ kind: String) async {
        do {
            let new: BackendState = try await app.call("devices_add", ["kind": .string(kind)])
            app.apply(new)
        } catch let failure as BackendError where failure.code == "connect_account" {
            settings.section = .connect
            await settings.act("connect_act", ["action": "add_device"])
        } catch let failure as BackendError {
            settings.error = failure
        } catch {
            settings.error = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
        }
        await reload()
    }

    func action(_ action: String, _ fields: [String: JSONValue] = [:]) async {
        var fields = fields
        fields["action"] = .string(action)
        await act("devices_action", fields)
    }

    func relay(_ action: String, _ fields: [String: JSONValue] = [:]) async {
        var fields = fields
        fields["action"] = .string(action)
        await act("devices_relay", fields)
    }

    func link(_ action: String, _ fields: [String: JSONValue] = [:]) async {
        var fields = fields
        fields["action"] = .string(action)
        await act("devices_link", fields)
    }

    func closeSheet() async {
        await act("devices_sheet_close")
    }
}
