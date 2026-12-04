import Foundation

/// The three ways into a new credential (ADR 0025 §4): a paste, a login form, or a form
/// of another kind.
enum NewCredentialRoute: String, CaseIterable, Identifiable, Sendable {
    case paste, login, other
    var id: String { rawValue }
}

/// One credential that a paste holds (`detect_paste` in `src/desktop/headless/organize.rs`).
/// It has no value.
struct PastedRow: Codable, Hashable, Identifiable, Sendable {
    struct Cap: Codable, Hashable, Sendable {
        var label: String
        var production: Bool
    }

    var key: String
    var title: String
    var kind: String
    var provider: String
    var service: String
    var variable: String?
    var host: String?
    var cap: Cap?

    var id: String { key }
    /// "Stripe · STRIPE_SECRET_KEY · api.stripe.com".
    var line: String { [provider, variable, host].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ") }
}

struct PasteDetection: Codable, Sendable {
    var rows: [PastedRow]
    /// The paste without its secrets: `STRIPE_SECRET_KEY=sk_test_••••••••`.
    var masked: String
    var nothingFound: String?
}

/// The inputs of a new credential of one kind (`new_form`).
struct NewForm: Codable, Sendable {
    struct Input: Codable, Hashable, Sendable {
        var key: String
        var label: String
        var optional: Bool
    }

    var kind: String
    var kindLabel: String
    var namePlaceholder: String
    var fields: [Input]
    var secrets: [Input]
    var otp: Bool
    var otpLabel: String
}

struct AddedItems: Codable, Sendable {
    var ids: [UInt64]
    var folder: String?
}

struct AddedItem: Codable, Sendable {
    var id: UInt64
    var folder: String?
}

extension VaultModel {
    /// The folder of the list: a new credential goes there unless the owner picks another.
    var placeFolderID: String? {
        if case .folder(let uuid) = app.place { return uuid }
        return nil
    }

    /// "New Credential…" on one route: the paste, a login, or another kind.
    func newCredential(_ route: NewCredentialRoute = .paste) {
        switch app.place {
        case .decisions, .agents: app.place = .allCredentials
        default: break
        }
        newRoute = route
        showingNew = true
    }

    /// What a paste holds. A detection that fails shows nothing: the owner keeps typing.
    func detect(_ text: String) async -> PasteDetection? {
        try? await app.call("detect_paste", ["text": .string(text)], as: PasteDetection.self)
    }

    func newForm(kind: String) async -> NewForm? {
        await app.run("new_form", ["kind": .string(kind)])
    }

    /// Add the kept rows of a paste. Throws for the sheet to show the message.
    func addPasted(text: String, rows: [JSONValue], folder: String?) async throws {
        let added = try await app.call("add_pasted", ["text": .string(text), "rows": .array(rows), "folder": JSONValue(folder)],
                                       as: AddedItems.self)
        if let first = added.ids.first { await revealSaved(first, folder: added.folder) }
    }

    /// Add a credential of the login or the other route. Throws for the sheet.
    func addItem(_ fields: [String: JSONValue]) async throws {
        let added = try await app.call("add", fields, as: AddedItem.self)
        await revealSaved(added.id, folder: added.folder)
    }

    /// Show the saved credential in its folder, even after a search or a filter.
    func revealSaved(_ id: UInt64, folder: String?) async {
        filter = .all
        search = ""
        app.place = folder.map(AppModel.Place.folder) ?? .allCredentials
        await reload()
        selection = [id]
    }
}

extension VaultModel {
    /// The sheets of organizing, for the snapshot tool: `-ApassyDemoNew paste|login|other`,
    /// `-ApassyDemoFolderSheet new|rename|move|delete` (of the folder of the list, else
    /// Work), `-ApassyDemoImport file|preview|report`, `-ApassyDemoDuplicates`, and
    /// `-ApassyDemoHosts declaration|undeclared|variable|connector` (of the selection).
    func startOrganizeDemo() async {
        let arguments = CommandLine.arguments
        func value(_ name: String) -> String? {
            arguments.firstIndex(of: name).flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }
        }
        if let route = value("-ApassyDemoNew").flatMap(NewCredentialRoute.init(rawValue:)) { newCredential(route) }
        if let sheet = value("-ApassyDemoFolderSheet") {
            let folder = placeFolderID ?? "work"
            switch sheet {
            case "new": newFolder(parent: placeFolderID)
            case "rename": renameFolder(folder)
            case "move": moveFolder(folder)
            default: deleteFolder(folder)
            }
        }
        if value("-ApassyDemoImport") != nil { showingImport = true }
        if arguments.contains("-ApassyDemoDuplicates") { showingDuplicates = true }
        if let sheet = value("-ApassyDemoHosts"), let id = selection.first {
            switch sheet {
            case "declaration": hostsSheet = .declaration(id, environment: nil)
            case "undeclared": hostsSheet = .declaration(id, environment: "development")
            case "variable": hostsSheet = .variable(id)
            default: hostsSheet = .connector(id)
            }
        }
    }
}
