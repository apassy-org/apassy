import Foundation
import Observation

/// "Save One-Time Code": the owner chooses the login that gets the code of a setup link.
///
/// The names in the link come from a website, so they only sort the logins and fill in a new one.
/// Nothing is saved before the owner clicks the button.
@MainActor @Observable
public final class SetupCodeForm: Identifiable {
    public enum Choice: Hashable, Sendable {
        case newLogin
        case login(Int64)
    }

    static let codeLabel = "One-time password"
    private static let changed = "The login changed. Choose it again."
    /// How many suggested logins show their username. Each one is a separate read.
    private static let maxUsernames = 8

    public let link: SetupCodeLink
    public private(set) var choice = Choice.newLogin
    /// The username of the suggested logins and of the chosen one.
    public private(set) var usernames: [Int64: String] = [:]
    /// The label of the code that the chosen login already has. The new code takes its place.
    public private(set) var replaces: String?
    public private(set) var isLoading = true
    public private(set) var isSaving = false
    public private(set) var error: String?
    public var query = ""

    // A new login.
    public var name: String
    public var username: String
    public var website = ""
    public var password = ""

    private var logins: [ItemSummary] = []
    /// The chosen login as the owner sees it. Nil while it loads, and when it cannot get the code.
    private var chosen: ItemDetails?
    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let editor: ItemEditModel
    /// The unlock that the logins came from. The core refuses the save after it ended.
    @ObservationIgnored private var unlockID: String?
    @ObservationIgnored private var selection = 0

    public init(link: SetupCodeLink, core: MacCore, editor: ItemEditModel) {
        self.link = link
        self.core = core
        self.editor = editor
        name = link.name
        username = link.account
    }

    /// The logins for the list, the suggested ones first.
    public var shownLogins: [ItemSummary] {
        let query = query.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return logins }
        return logins.filter {
            [$0.name, $0.service, $0.project, usernames[$0.id] ?? ""].contains {
                $0.localizedCaseInsensitiveContains(query)
            }
        }
    }

    public var hasLogins: Bool { !logins.isEmpty }

    public var canSave: Bool {
        guard !isLoading, !isSaving else { return false }
        switch choice {
        case .newLogin:
            return ![name, username].contains { $0.trimmingCharacters(in: .whitespaces).isEmpty } && !password.isEmpty
        case .login:
            return chosen != nil
        }
    }

    public func load() async {
        defer { isLoading = false }
        unlockID = await core.unlockToKeep(editor.unlockID)
        do {
            let all = try await core.items(kind: .login)
            // The core also searches the website and the username, which the list does not have.
            let byIssuer = try await matches(link.issuer)
            let byAccount = try await matches(link.account)
            func rank(_ item: ItemSummary) -> Int {
                (byIssuer.contains(item.id) ? 2 : 0) + (byAccount.contains(item.id) ? 1 : 0)
            }
            let ranked = all.sorted {
                let (first, second) = (rank($0), rank($1))
                if first != second { return first > second }
                let order = $0.name.localizedStandardCompare($1.name)
                return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
            }
            for item in ranked.prefix(Self.maxUsernames) where rank(item) > 0 {
                usernames[item.id] = try await core.item(id: item.id).username
            }
            logins = ranked
            // Only one best login of the service is a safe guess. An equal account name is not enough.
            if let best = ranked.first, rank(best) >= 2, ranked.count(where: { rank($0) == rank(best) }) == 1 {
                await choose(.login(best.id))
            }
        } catch {
            report(error)
        }
    }

    public func choose(_ choice: Choice) async {
        guard !isSaving else { return }
        selection += 1
        let current = selection
        self.choice = choice
        chosen = nil
        replaces = nil
        error = nil
        guard case .login(let id) = choice else { return }
        do {
            let item = try await core.item(id: id)
            guard current == selection else { return }
            usernames[id] = item.username
            let codes = item.details.filter(\.totp)
            guard codes.count <= 1 else {
                error = "This login has more than one code. Edit the login to change one of them."
                return
            }
            replaces = codes.first?.label
            chosen = item
        } catch {
            if current == selection { report(error) }
        }
    }

    /// Saves the code. Nil: it was not saved, and `error` says why.
    public func save() async -> ItemSaved? {
        guard canSave else { return nil }
        isSaving = true
        error = nil
        defer { isSaving = false }
        do {
            let saved = switch choice {
            case .newLogin: try await saveNewLogin()
            case .login: try await saveToChosen()
            }
            password = ""
            return saved
        } catch {
            report(error)
            return nil
        }
    }

    public func wipe() { password = "" }

    private func matches(_ text: String) async throws -> Set<Int64> {
        guard !text.isEmpty else { return [] }
        return Set(try await core.items(query: text, kind: .login).map(\.id))
    }

    private func saveNewLogin() async throws -> ItemSaved {
        var draft = ItemEditorDraft(.login)
        draft.draft.name = name
        draft.draft.username = username
        draft.draft.website = website
        draft.secrets[.password] = password
        return try await save(draft, original: nil)
    }

    private func saveToChosen() async throws -> ItemSaved {
        guard let chosen else { throw CoreError.notFound }
        let form = try await editor.form(id: chosen.id, in: unlockID)
        guard form.revision == chosen.revision else {
            throw ItemEditFailure(code: "conflict", message: Self.changed)
        }
        return try await save(ItemEditorDraft(form), original: form)
    }

    private func save(_ draft: ItemEditorDraft, original: ItemForm?) async throws -> ItemSaved {
        var draft = draft
        defer { draft.wipeInputs() }
        let index: Int
        if let replaces {
            // The button said "Replace Code", so the save never adds a second one.
            guard let old = draft.details.firstIndex(where: { $0.draft.label == replaces }) else {
                throw ItemEditFailure(code: "conflict", message: Self.changed)
            }
            index = old
        } else {
            guard draft.canAddDetail else {
                throw ItemEditFailure(
                    code: "invalid_input", message: "This login has too many custom details. Remove one first."
                )
            }
            draft.details.append(.init(draft: ItemDraftDetail(label: Self.codeLabel)))
            index = draft.details.endIndex - 1
        }
        draft.details[index].draft.hidden = true
        draft.details[index].draft.value = ""
        draft.details[index].secret = link.uri
        let input = try draft.submission()
        return try await editor.save(
            input.draft, original: original, in: unlockID, secrets: input.secrets, detailSecrets: input.details
        )
    }

    private func report(_ error: any Error) {
        self.error = (error as? R9TemplateError)?.message ?? ItemEditModel.displayMessage(error)
    }
}
