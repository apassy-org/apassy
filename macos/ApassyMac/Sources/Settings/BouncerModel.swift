import Foundation
import Observation

/// Settings › Bouncer: its data, loaded from the backend (`src/desktop/headless/bouncer.rs`)
/// while the section shows, and reloaded when `state.changes` grows. The view owns it, so
/// a lock (the section goes away) forgets everything.
@MainActor
@Observable
final class BouncerModel {
    /// The "Use My Server" sheet: step 1, then the consent screen.
    struct Hosting: Identifiable {
        let id = UUID()
        var commands: String
        var consent: BouncerConsent?
    }

    @ObservationIgnored weak var app: AppModel?
    private(set) var data: BouncerData?
    /// The last load failed: the section shows why.
    private(set) var loadFailure: String?
    /// A failed action, for the alert of the section.
    var error: BackendError?
    var hosting: Hosting?
    var removing: BouncerData.Learning.Pattern?
    /// "Use My Server" was pressed: it asks the owner check once the sheet is gone.
    @ObservationIgnored var submitHosting = false

    /// The brain starts or installs, or a training or an upload runs: read again often.
    var busy: Bool {
        data?.brain?.busy == true || data?.learning?.models?.training == true
            || data?.learning?.models?.placing != nil
    }

    func reload() async {
        guard let app, app.isOpen else {
            data = nil
            return
        }
        do {
            data = try await app.call("bouncer", as: BouncerData.self)
            loadFailure = nil
        } catch {
            loadFailure = (error as? BackendError)?.message ?? "Apassy gave an answer that this window cannot read."
        }
    }

    /// An action that answers the new `state`. A failure shows in the alert.
    func act(_ method: String, _ fields: [String: JSONValue] = [:]) async {
        guard let app else { return }
        do {
            // The demo answers null where the backend answers `state`.
            if let new: BackendState = try await app.call(method, fields, as: BackendState?.self) { app.apply(new) }
        } catch let failure as BackendError {
            error = failure
        } catch {
            self.error = BackendError(code: "internal", message: "Apassy gave an answer that this window cannot read.")
        }
        await reload()
    }

    // MARK: Use My Server

    func openHosting() async {
        guard let app else { return }
        do {
            let start: BouncerHostingStart = try await app.call("bouncer_hosting_open")
            submitHosting = false
            hosting = Hosting(commands: start.commands)
        } catch let failure as BackendError {
            error = failure
        } catch {}
    }

    /// Step 1 → the consent screen. A failure is the form's own (thrown).
    func continueHosting(address: String, token: String) async throws {
        guard let app else { return }
        let consent: BouncerConsent = try await app.call(
            "bouncer_hosting_continue", ["address": .string(address), "token": .string(token)])
        hosting?.consent = consent
    }

    /// The sheet is gone: ask the owner check of the change, or end the draft.
    func hostingClosed() async {
        let submit = submitHosting
        submitHosting = false
        await act(submit ? "bouncer_hosting_submit" : "bouncer_hosting_close")
    }

    // MARK: Demo screenshots

    /// `-ApassyDemoBouncerSheet server|consent`: open "Use My Server" at that step.
    func showDemoSheet() async {
        guard app?.isDemo == true,
              let index = CommandLine.arguments.firstIndex(of: "-ApassyDemoBouncerSheet"),
              index + 1 < CommandLine.arguments.count, hosting == nil else { return }
        await openHosting()
        if CommandLine.arguments[index + 1] == "consent" {
            try? await continueHosting(address: "https://brain.example-tailnet.ts.net", token: "")
        }
    }

    /// `-ApassyDemoBouncerScroll <section>`: the section the snapshot scrolls to.
    static var demoScroll: String? {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyDemoBouncerScroll"), index + 1 < arguments.count else { return nil }
        return arguments[index + 1]
    }
}
