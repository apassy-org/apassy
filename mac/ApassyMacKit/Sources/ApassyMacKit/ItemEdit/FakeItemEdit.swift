import Foundation
import Synchronization

final class FakeItemEdit: Sendable {
    private struct Store: Sendable {
        var nextAttempt: UInt64 = 0
        var itemID: Int64 = 100
        var active: Attempt?
        var drafts: [String: [Int64: ItemDraft]] = [:]
        var environments: [String: [Int64: ItemEnvironment]] = [:]
        var alwaysAsk: [String: Set<Int64>] = [:]
        var removedAnswers: [String: Set<UInt64>] = [:]
        var confirmed: Set<String> = []
    }

    private struct Attempt: Sendable {
        let path: String
        let request: Request
        let check: OwnerCheck
        let item: Int64
        let revision: UInt64
        let action: ItemAttempt.Action
        var state: ItemAttempt.State = .checking
        var outcome: ItemAttempt.Outcome?
        var clearIn: UInt64?
        var message: String?
        var available = false

        var view: ItemAttempt {
            ItemAttempt(
                attempt: check.attempt, id: item, action: action, state: state,
                outcome: outcome, clearIn: clearIn, message: message
            )
        }
    }

    // The fake keeps form metadata and uses its own synthetic reveal bytes.
    // It does not decode or keep the secret inputs from a save request.
    private struct Request: Decodable, Sendable {
        let op: String
        let id: Int64?
        let revision: UInt64?
        let review_digest: String?
        let draft: ItemDraft?
        let environment: ItemEnvironment?
        let field: String?
        let attempt: UInt64?
        let answer: UInt64?
        let always_ask: Bool?
        let agent: UInt64?
        let kind: String?
    }

    private let store = Mutex(Store())
    private let removeException: (@Sendable (UInt64, UInt64, String) -> Bool)?

    init(removeException: (@Sendable (UInt64, UInt64, String) -> Bool)? = nil) {
        self.removeException = removeException
    }

    var handlers: [String: FakeTransport.Handler] {
        let ops = [
            "item_actions", "item_form", "item_create", "item_update", "item_environment",
            "item_reveal", "item_reveal_field", "item_copy", "item_code_copy", "item_archive", "item_unarchive",
            "item_delete", "item_attempt", "item_cancel", "item_answer_remove", "item_always_ask",
            "item_exception_remove", "item_confirm_review", "review_items",
        ]
        let handle: FakeTransport.Handler = { [self] fake, data in try respond(fake, data) }
        return Dictionary(uniqueKeysWithValues: ops.map { ($0, handle) })
    }

    private func respond(_ fake: isolated FakeTransport, _ data: Data) throws -> String {
        guard let request = try? JSONDecoder().decode(Request.self, from: data) else {
            return try fake.failure("invalid_input", "Check the credential information.")
        }
        let session = fake.session
        if request.op == "item_cancel" {
            if let check = store.withLock({ state -> OwnerCheck? in
                guard var attempt = state.active, attempt.check.attempt == request.attempt else { return nil }
                attempt.available = false
                if attempt.state == .checking {
                    attempt.state = .failed
                    attempt.message = "The credential action stopped."
                }
                state.active = attempt
                return attempt.check
            }) {
                fake.emitOwnerCheck(.cancel(check.checkID))
                fake.emit(topics: ["items"])
            }
            return try fake.success(EmptyResult())
        }
        guard let path = session.vault?.path else { return try fake.failure("no_vault", "Open a vault first.") }
        guard session.state == .unlocked else { return try fake.failure("locked", "Unlock the vault first.") }
        if request.op == "review_items" {
            let items = store.withLock { state in
                fake.activeItems.filter { $0.id == 13 && !state.confirmed.contains(path) }
                    .map { ReviewItem(id: $0.id, name: $0.name) }
            }
            return try fake.success(ReviewItems(items: items))
        }
        if request.op == "item_attempt" {
            guard let attempt = store.withLock({ $0.active }), attempt.path == path,
                  attempt.check.attempt == request.attempt else {
                return try fake.failure("not_found", "The credential action ended.")
            }
            return try fake.success(attempt.view)
        }

        let item = fake.activeItems.first { $0.id == request.id }
        if request.op != "item_create" && item == nil {
            return try fake.failure("not_found", "The credential does not exist.")
        }
        if let revision = request.revision, revision != item?.revision {
            return try fake.failure("conflict", "The credential changed. Open it again.")
        }

        switch request.op {
        case "item_create", "item_update":
            guard let draft = request.draft, !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  item?.kind == nil || item?.kind == draft.kind else {
                return try fake.failure("invalid_input", "Check the credential information.")
            }
            let id = item?.id ?? store.withLock { state in
                state.itemID += 1
                return state.itemID
            }
            let revision = (item?.revision ?? 0) + 1
            fake.activeItems = fake.activeItems.filter { $0.id != id }
                + [Self.detail(id: id, revision: revision, draft: draft, archived: item?.archived ?? false)]
            // As the core: a new structured item starts with "Always ask me", and an edit keeps the setting.
            let asks = item == nil && R9Template.inDetails(
                isCustom: draft.kind == .custom, service: draft.service, mainName: draft.fieldName
            )?.asksEveryTime == true
            store.withLock { state in
                state.drafts[path, default: [:]][id] = draft
                if asks { state.alwaysAsk[path, default: []].insert(id) }
            }
            fake.emit(topics: ["items"])
            return try fake.success(ItemSaved(id: id, revision: revision))
        default:
            guard let item else { return try fake.failure("not_found", "The credential does not exist.") }
            return try respond(fake, request, item, path: path)
        }
    }

    private func respond(
        _ fake: isolated FakeTransport, _ request: Request, _ item: ItemDetails, path: String
    ) throws -> String {
        let environment = store.withLock { $0.environments[path]?[item.id] }
            ?? (item.name == "Stripe live" ? .production : .development)
        let fields = Self.revealFields(item)
        let codes = item.details.filter(\.totp).map { ItemActions.Code(field: $0.name, label: $0.label) }
        let alwaysAsk = store.withLock { $0.alwaysAsk[path, default: []].contains(item.id) }
        let answers = store.withLock { state in
            item.id == 12 ? Self.sampleAnswers.filter { !state.removedAnswers[path, default: []].contains($0.id) } : []
        }
        let review = store.withLock { state in
            item.id == 13 && !state.confirmed.contains(path) ? Self.sampleReview : nil
        }
        switch request.op {
        case "item_actions":
            return try fake.success(ItemActions(
                id: item.id, revision: item.revision, production: environment == .production, archived: item.archived,
                copyable: item.archived ? [] : fields.map(\.name),
                codes: item.archived ? [] : codes, clipboard: true, clipboardNote: nil,
                alwaysAsk: alwaysAsk, answers: answers, review: review
            ))
        case "item_form":
            var draft = store.withLock { $0.drafts[path]?[item.id] } ?? Self.formDraft(item)
            draft.details = item.details.map {
                ItemDraftDetail(label: $0.label, value: $0.value ?? "", hidden: $0.hidden, stored: $0.hidden ? $0.name : nil)
            }
            let filled = !item.secretFields.isEmpty
            return try fake.success(ItemForm(
                id: item.id, revision: item.revision, draft: draft,
                secrets: .init(
                    token: filled && item.kind == .apiKey,
                    password: filled && [.login, .database].contains(item.kind),
                    privateKey: filled && item.kind == .sshKey, keyPassphrase: false,
                    customValue: filled && item.kind == .custom
                ),
                environment: environment
            ))
        case "item_archive":
            Self.archive(item, fake: fake, archived: true)
            fake.emit(topics: ["items"])
            return try fake.success(EmptyResult())
        default:
            let action: ItemAttempt.Action
            let offered: Bool
            switch request.op {
            case "item_environment":
                guard let target = request.environment,
                      (target == .production) != (environment == .production) else {
                    return try fake.failure("invalid_input", "The Production setting is unchanged.")
                }
                (action, offered) = (.environment, true)
            case "item_answer_remove":
                (action, offered) = (.removeAnswer, answers.contains { $0.id == request.answer })
            case "item_always_ask":
                (action, offered) = (.alwaysAsk, request.always_ask == !alwaysAsk)
            case "item_confirm_review":
                guard let review, request.review_digest == review.digest else {
                    return try fake.failure("conflict", "The agent settings changed. Review them again.")
                }
                (action, offered) = (.confirmReview, true)
            case "item_exception_remove":
                (action, offered) = (.removeException, request.agent != nil && request.kind != nil)
            case "item_reveal":
                guard request.field == nil else {
                    return try fake.failure("invalid_input", "The request is invalid or has a missing field.")
                }
                (action, offered) = (.reveal, !fields.isEmpty)
            case "item_reveal_field":
                guard let field = request.field, request.revision != nil else {
                    return try fake.failure("invalid_input", "The request is invalid or has a missing field.")
                }
                (action, offered) = (.reveal, fields.contains { $0.name == field })
            case "item_copy":
                (action, offered) = (.copy, !item.archived && fields.contains { $0.name == request.field })
            case "item_code_copy":
                (action, offered) = (.codeCopy, !item.archived && codes.contains { $0.field == request.field })
            case "item_unarchive": (action, offered) = (.unarchive, item.archived)
            case "item_delete": (action, offered) = (.delete, true)
            default: return try fake.failure("invalid_input", "Invalid credential action.")
            }
            guard offered else { return try fake.failure("not_offered", "This credential action is not available.") }
            return try start(fake, request, item: item, action: action, path: path)
        }
    }

    private func start(
        _ fake: isolated FakeTransport, _ request: Request, item: ItemDetails, action: ItemAttempt.Action, path: String
    ) throws -> String {
        let tightening = (action == .environment && request.environment == .production)
            || action == .removeAnswer || (action == .alwaysAsk && request.always_ask == true)
            || (action == .removeException && request.kind == "only")
        let check = store.withLock { state -> OwnerCheck? in
            if state.active?.path == path, state.active?.state == .checking { return nil }
            state.nextAttempt += 1
            let check = OwnerCheck(
                checkID: UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: ""),
                attempt: state.nextAttempt, question: nil, method: .passphrase, title: "Confirm the credential action",
                reason: "Confirm with your Apassy passphrase.", fresh: true, allowPassphrase: true,
                error: nil, subject: "item", item: UInt64(item.id)
            )
            var attempt = Attempt(path: path, request: request, check: check, item: item.id, revision: item.revision, action: action)
            if tightening {
                switch action {
                case .environment: state.environments[path, default: [:]][item.id] = .production
                case .alwaysAsk: state.alwaysAsk[path, default: []].insert(item.id)
                case .removeAnswer:
                    if let id = request.answer { state.removedAnswers[path, default: []].insert(id) }
                case .removeException:
                    if let agent = request.agent { _ = removeException?(agent, UInt64(item.id), "only") }
                default: break
                }
                attempt.state = .done
                attempt.outcome = .saved
            }
            state.active = attempt
            return check
        }
        guard let check else { return try fake.failure("busy", "An owner check is active.") }
        fake.registerOwnerCheckFinish(subject: "item") { [self] fake, data in try finish(fake, data) }
        fake.registerSecret(op: "item_revealed") { [self] fake, data in try takeReveal(fake, data) }
        if !tightening { fake.emitOwnerCheck(.check(check)) }
        fake.emit(topics: action == .removeException ? ["items", "agents"] : ["items"])
        return try fake.success(ItemStarted(state: tightening ? .done : .checking, attempt: check.attempt))
    }

    private func finish(_ fake: isolated FakeTransport, _ data: Data) throws -> String {
        let response = try JSONDecoder().decode(CoreRequest.self, from: data)
        guard var attempt = store.withLock({ $0.active }), attempt.state == .checking,
              attempt.check.checkID == response.checkID, attempt.path == fake.session.vault?.path else {
            return try fake.failure("not_found", "The owner check ended.")
        }
        if response.outcome == .passphrase, response.passphrase != FakeTransport.fixturePassphrase {
            let previous = attempt.check
            let next = OwnerCheck(
                checkID: UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: ""),
                attempt: previous.attempt, question: nil, method: previous.method, title: previous.title,
                reason: previous.reason, fresh: previous.fresh, allowPassphrase: previous.allowPassphrase,
                error: .wrongPassphrase, subject: previous.subject, item: previous.item
            )
            attempt = Attempt(
                path: attempt.path, request: attempt.request, check: next, item: attempt.item,
                revision: attempt.revision, action: attempt.action
            )
            store.withLock { $0.active = attempt }
            fake.emitOwnerCheck(.check(next))
            return try fake.success(EmptyResult())
        }

        let item = fake.activeItems.first { $0.id == attempt.item && $0.revision == attempt.revision }
        if fake.session.state == .unlocked, response.outcome == .passphrase, let item {
            attempt.state = .done
            switch attempt.action {
            case .reveal:
                attempt.outcome = .revealed
                attempt.available = true
            case .copy, .codeCopy:
                attempt.outcome = .copied
                attempt.clearIn = 30
            case .delete:
                fake.activeItems.removeAll { $0.id == item.id }
                attempt.outcome = .deleted
            case .unarchive:
                Self.archive(item, fake: fake, archived: false)
                attempt.outcome = .restored
            case .environment:
                store.withLock { $0.environments[attempt.path, default: [:]][item.id] = attempt.request.environment }
                attempt.outcome = .saved
            case .alwaysAsk:
                _ = store.withLock { $0.alwaysAsk[attempt.path, default: []].remove(item.id) }
                attempt.outcome = .saved
            case .confirmReview:
                _ = store.withLock { $0.confirmed.insert(attempt.path) }
                attempt.outcome = .saved
            case .removeException:
                if let agent = attempt.request.agent, let kind = attempt.request.kind,
                   removeException?(agent, UInt64(item.id), kind) == true {
                    attempt.outcome = .saved
                } else {
                    attempt.state = .failed
                    attempt.message = "The exception is no longer available."
                }
            case .removeAnswer:
                attempt.state = .failed
            }
        } else {
            attempt.state = .failed
            attempt.message = item == nil ? "The credential changed. Open it again." : "The credential action stopped."
        }
        store.withLock { $0.active = attempt }
        fake.emit(topics: ["items", "agents", "review"])
        return try fake.success(EmptyResult())
    }

    private static let sampleAnswers = [
        ItemAnswer(id: 1, project: "Payments", duration: .for24Hours, scope: "production", action: "read"),
        ItemAnswer(id: 2, project: "Payments", duration: .untilLock, scope: "project", action: "change"),
    ]
    private static let sampleReview = ItemReviewSettings(
        digest: "synthetic-review-settings",
        declaration: "Production · Read only · Payments",
        variable: "STRIPE_SECRET_KEY",
        variableField: "Gets the field Token",
        connector: "https://api.stripe.com"
    )

    private func takeReveal(_ fake: isolated FakeTransport, _ data: Data) throws -> SecretReply {
        let request = try JSONDecoder().decode(Request.self, from: data)
        guard fake.session.state == .unlocked else {
            return SecretReply(Array(try fake.failure("locked", "Unlock the vault first.").utf8))
        }
        guard let attempt = store.withLock({ state -> Attempt? in
            guard var attempt = state.active, attempt.available, attempt.check.attempt == request.attempt else {
                return nil
            }
            attempt.available = false
            state.active = attempt
            return attempt
        }), attempt.path == fake.session.vault?.path,
              let item = fake.activeItems.first(where: { $0.id == attempt.item && $0.revision == attempt.revision }) else {
            return SecretReply(Array(try fake.failure("not_found", "The credential action ended.").utf8))
        }

        // The field comes from the request of the owner check, as in the core.
        var fields = Self.revealFields(item)
        if attempt.request.op == "item_reveal_field" {
            fields.removeAll { $0.name != attempt.request.field }
        }
        guard !fields.isEmpty else {
            return SecretReply(Array(try fake.failure("not_found", "The credential action ended.").utf8))
        }

        let encoder = JSONEncoder()
        let prefix = #"{"ok":true,"result":{"id":\#(item.id),"seconds":30,"values":["#
        let metadata = try fields.map { field -> [UInt8] in
            var data = Array(#"{"field":"#.utf8)
            data.append(contentsOf: try encoder.encode(field.name))
            data.append(contentsOf: #","label":"#.utf8)
            data.append(contentsOf: try encoder.encode(field.label))
            data.append(contentsOf: #","hex":""#.utf8)
            return data
        }
        let sample = "synthetic-only".utf8
        let digits = SecretInput.hexDigits
        var bytes = [UInt8]()
        bytes.reserveCapacity(prefix.utf8.count + metadata.reduce(0) { $0 + $1.count + 3 + 2 * sample.count } + 3)
        bytes.append(contentsOf: prefix.utf8)
        for (index, field) in metadata.enumerated() {
            if index != 0 { bytes.append(44) }
            bytes.append(contentsOf: field)
            for byte in sample {
                bytes.append(digits[Int(byte >> 4)])
                bytes.append(digits[Int(byte & 15)])
            }
            bytes.append(contentsOf: [34, 125])
        }
        bytes.append(contentsOf: "]}}".utf8)
        return SecretReply(bytes)
    }

    private static func revealFields(_ item: ItemDetails) -> [SecretField] {
        var result = item.secretFields.filter { field in !item.details.contains { $0.name == field.name && $0.totp } }
        for detail in item.details where detail.hidden && !detail.totp && !result.contains(where: { $0.name == detail.name }) {
            result.append(SecretField(name: detail.name, label: detail.label))
        }
        return result
    }

    private static func formDraft(_ item: ItemDetails) -> ItemDraft {
        var draft = ItemDraft()
        draft.kind = item.kind
        draft.name = item.name
        draft.service = item.service
        draft.project = item.project
        draft.notes = item.notes
        draft.username = item.username
        draft.website = item.website
        draft.host = item.host
        if item.kind == .database { draft.databaseName = "example" }
        if item.kind == .custom { draft.fieldName = "value" }
        return draft
    }

    private static func detail(id: Int64, revision: UInt64, draft: ItemDraft, archived: Bool) -> ItemDetails {
        let field: SecretField = switch draft.kind {
        case .apiKey: SecretField(name: "token", label: "Token")
        case .login, .database: SecretField(name: "password", label: "Password")
        case .sshKey: SecretField(name: "private_key", label: "Private key")
        case .custom: SecretField(name: draft.fieldName, label: "Secret value")
        }
        let details = draft.details.map { detail in
            Detail(
                name: "x_" + detail.label.utf8.map { String(format: "%02x", $0) }.joined(),
                label: detail.label, value: detail.value, hidden: detail.hidden,
                totp: detail.hidden && ["otp", "totp", "one-time password"].contains(detail.label.lowercased())
            )
        }
        return ItemDetails(
            id: id, name: draft.name, kind: draft.kind, service: draft.service, project: draft.project, notes: draft.notes,
            username: draft.username, website: draft.website, host: draft.host, revision: revision, archived: archived,
            secretFields: [field], details: details
        )
    }

    private static func archive(_ item: ItemDetails, fake: isolated FakeTransport, archived: Bool) {
        guard let index = fake.activeItems.firstIndex(where: { $0.id == item.id }) else { return }
        fake.activeItems[index] = ItemDetails(
            id: item.id, name: item.name, kind: item.kind, service: item.service, project: item.project, notes: item.notes,
            username: item.username, website: item.website, host: item.host, revision: item.revision, archived: archived,
            secretFields: item.secretFields, details: item.details
        )
    }
}
