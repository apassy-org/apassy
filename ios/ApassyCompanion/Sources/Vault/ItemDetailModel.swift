import ApassyVaultKit
import Foundation
import Observation

/// One item on the screen: its fields, and the secrets that the owner revealed after an owner
/// check. A revealed value stays for 30 s at most, and goes at once when the app leaves the
/// screen (`dropSecrets`).
@MainActor
@Observable
final class ItemDetailModel {
    /// A value in large type: one character per cell.
    struct LargeType: Identifiable, Equatable {
        let id = UUID()
        let label: String
        let value: String
        let secret: Bool
    }

    /// A one-time code on the screen, and when it arrived.
    struct ShownCode: Equatable {
        var code: TotpCode
        var fetchedAt: Date

        /// The seconds left of the code at `date`.
        func remaining(at date: Date) -> Double {
            max(0, Double(code.remaining) - date.timeIntervalSince(fetchedAt))
        }
    }

    /// The file of the item on the screen, after its owner check.
    struct FilePreview: Identifiable, Equatable {
        let id = UUID()
        let title: String
        let kind: ItemDetailFile.Kind
        let contents: Data
    }

    /// What the last action on the file did. It never has a value of the item in it.
    struct FileNotice: Equatable {
        let text: String
        let isProblem: Bool
    }

    let id: UInt64
    private(set) var detail: ItemDetail?
    private(set) var loadError: String?
    /// The item is not in the vault any more (deleted, here or on a Mac).
    private(set) var isGone = false
    /// Revealed secrets by field name.
    private(set) var revealed: [String: String] = [:]
    /// One-time codes on the screen by field name.
    private(set) var codes: [String: ShownCode] = [:]
    private(set) var largeType: LargeType?
    private(set) var filePreview: FilePreview?
    private(set) var fileNotice: FileNotice?
    private(set) var history: [ItemEvent]?
    /// The other version of this item after a sync conflict, and what differs.
    private(set) var conflict: ItemConflict?
    /// Fields whose owner check or call runs.
    private(set) var working: Set<String> = []
    /// An owner check or a call of the options runs.
    private(set) var isSavingOptions = false

    @ObservationIgnored let vault: VaultModel
    @ObservationIgnored private let revealLifetime: Duration
    @ObservationIgnored private let now: @MainActor () -> Date
    @ObservationIgnored private var expiryTasks: [String: Task<Void, Never>] = [:]
    /// Bumped by `dropSecrets`. With `vault.revealEpoch` it marks a value that arrives after the
    /// screen dropped its secrets: such a value is not kept.
    @ObservationIgnored private var drops = 0

    init(
        id: UInt64, vault: VaultModel, revealLifetime: Duration = .seconds(30),
        now: @escaping @MainActor () -> Date = { Date() }
    ) {
        self.id = id
        self.vault = vault
        self.revealLifetime = revealLifetime
        self.now = now
    }

    var title: String { detail?.row.title ?? vault.item(id)?.title ?? "" }

    /// The last use, as the list has it: a secret that shows now is newer than the read of `detail`.
    var usedAt: Int64? {
        [detail?.row.usedAt, vault.item(id)?.usedAt].compactMap { $0 }.max()
    }

    /// The item that this conflict copy was made from.
    var original: ItemRow? {
        guard let of = detail?.row.conflictOf else { return nil }
        return vault.item(of)
    }

    func load() async {
        do {
            let fresh = try await vault.service.item(id: id)
            // A changed item may have other fields: what was revealed belongs to the old version.
            if let detail, detail.row.revision != fresh.row.revision { dropSecrets() }
            detail = fresh
            loadError = nil
            isGone = false
            await loadConflict()
            if history != nil { await loadHistory() }
        } catch let error as VaultError where error.code == .notFound {
            dropSecrets()
            isGone = true
        } catch let error as VaultError where error.code == .locked {
            vault.report(error)
        } catch {
            loadError = error.localizedDescription
        }
    }

    /// Find the other version, then ask the core what differs. It compares only items that are not
    /// archived and that it sees as one credential.
    private func loadConflict() async {
        guard var found = ItemConflict(of: id, in: vault.items) else {
            conflict = nil
            return
        }
        guard let other = found.other, !found.isArchived, !other.archived else {
            conflict = found
            return
        }
        // The last answer stays on the screen while the core compares again.
        if conflict?.other == other { found.comparison = conflict?.comparison }
        conflict = found
        let groups = (try? await vault.service.duplicates()) ?? []
        guard conflict?.other == other else { return }
        conflict?.comparison = .init(groups.first { $0.member(id) != nil && $0.member(other.id) != nil })
    }

    func loadHistory() async {
        history = (try? await vault.service.history(id: id)) ?? []
    }

    // MARK: Reveal

    func isRevealed(_ field: FieldView) -> Bool { revealed[field.name] != nil }

    /// Show a secret after the owner check, for 30 s.
    func reveal(_ field: FieldView) async {
        guard field.secret, !isFileContents(field), !working.contains(field.name) else { return }
        working.insert(field.name)
        defer { working.remove(field.name) }
        let reason = "Show the \(VaultText.phrase(field.label)) of “\(title)”"
        let asked = stamp
        guard let value = await vault.releaseSecret(itemID: id, field: field.name, reason: reason), asked == stamp
        else { return }
        revealed[field.name] = value
        expire(field.name) { model in model.revealed[field.name] = nil }
    }

    func hide(_ field: FieldView) {
        revealed[field.name] = nil
        expiryTasks[field.name]?.cancel()
        expiryTasks[field.name] = nil
    }

    func copy(_ field: FieldView) async {
        guard !isFileContents(field), !working.contains(field.name) else { return }
        working.insert(field.name)
        defer { working.remove(field.name) }
        await vault.copy(field, of: title, itemID: id)
    }

    // MARK: One-time codes

    /// Show the code after the owner check, for 30 s, as a revealed value. `runCode` fetches the
    /// next one each period while it shows.
    func showCode(_ field: FieldView) async {
        guard field.role == .totp, !working.contains(field.name) else { return }
        working.insert(field.name)
        defer { working.remove(field.name) }
        let asked = stamp
        guard await vault.gate.confirm(reason: "Show the one-time password of “\(title)”") else { return }
        await fetchCode(field.name, asked: asked)
        guard codes[field.name] != nil else { return }
        expire(Self.codeKey(field.name)) { model in model.codes[field.name] = nil }
    }

    func hideCode(_ field: FieldView) {
        codes[field.name] = nil
        expiryTasks[Self.codeKey(field.name)]?.cancel()
        expiryTasks[Self.codeKey(field.name)] = nil
    }

    /// While the code is on the screen, fetch the next one when the period ends. It stops when
    /// the code expires or the secrets are dropped; the view also cancels it when the item leaves
    /// the screen.
    func runCode(_ field: FieldView) async {
        let started = stamp
        while !Task.isCancelled, let shown = codes[field.name] {
            guard started == stamp else {
                codes[field.name] = nil
                return
            }
            // A little past the end of the period, checked at least each second.
            let wait = Double(shown.code.remaining) - now().timeIntervalSince(shown.fetchedAt) + 0.15
            if wait > 0 {
                try? await Task.sleep(for: .milliseconds(Int(min(wait, 1) * 1000)))
                continue
            }
            await fetchCode(field.name, asked: started)
        }
    }

    /// Fetch a code; it is kept only when nothing was dropped since `asked`.
    private func fetchCode(_ name: String, asked: Stamp) async {
        do {
            let code = try await vault.service.totp(id: id, field: name)
            guard asked == stamp else { return }
            codes[name] = ShownCode(code: code, fetchedAt: now())
        } catch {
            codes[name] = nil
            vault.report(error)
        }
    }

    private static func codeKey(_ name: String) -> String { "code:\(name)" }

    /// The drops of the vault and of this screen at a moment.
    private struct Stamp: Equatable {
        let epoch: Int
        let drops: Int
    }

    private var stamp: Stamp { Stamp(epoch: vault.revealEpoch, drops: drops) }

    /// Copy the current code, after its own owner check (a copy is its own action). A lock, the
    /// background, another vault, or a drop of revealed values during the check or the read
    /// leaves the pasteboard alone.
    func copyCode(_ field: FieldView) async {
        guard !working.contains(field.name), let session = vault.currentSession else { return }
        working.insert(field.name)
        defer { working.remove(field.name) }
        guard await vault.gate.confirm(reason: "Copy the one-time password of “\(title)”"), vault.holdsSecret(session)
        else { return }
        do {
            let code = try await vault.service.totp(id: id, field: field.name)
            vault.copySecret(code.code, in: session)
        } catch {
            if vault.holdsSecret(session) { vault.report(error) }
        }
    }

    // MARK: Large type

    /// Show a value in large type. A secret one after the owner check, for 30 s.
    func showLargeType(_ field: FieldView) async {
        guard !isFileContents(field), !working.contains(field.name) else { return }
        if !field.secret {
            largeType = LargeType(label: field.label, value: field.value ?? "", secret: false)
            return
        }
        working.insert(field.name)
        defer { working.remove(field.name) }
        let reason = "Show the \(VaultText.phrase(field.label)) of “\(title)” in large type"
        let asked = stamp
        guard let value = await vault.releaseSecret(itemID: id, field: field.name, reason: reason), asked == stamp
        else { return }
        largeType = LargeType(label: field.label, value: value, secret: true)
        expire("largeType") { model in model.largeType = nil }
    }

    func closeLargeType() {
        largeType = nil
        expiryTasks["largeType"]?.cancel()
        expiryTasks["largeType"] = nil
    }

    // MARK: The file of an item

    /// The contents of a file item. They are stored as Base64: no action shows or copies that text.
    private var fileField: FieldView? {
        guard let detail, detail.template == .file else { return nil }
        return detail.fields.first { !$0.custom && $0.name == R9Template.file.mainName }
    }

    private func isFileContents(_ field: FieldView) -> Bool { field.name == fileField?.name }

    /// The format of the file, as the item says it. It is plain, so it needs no owner check.
    private var fileFormat: String { detail?.templateValue(R9TemplateFile.formatLabel) ?? "" }

    /// How this screen can show the file; nil for a format without a preview.
    var filePreviewKind: ItemDetailFile.Kind? {
        fileField == nil ? nil : ItemDetailFile.Kind(format: fileFormat)
    }

    /// An owner check or an export of the file runs.
    var isFileBusy: Bool { fileField.map { working.contains($0.name) } ?? false }

    /// Show the file after the owner check, for 30 s. The contents stay in memory.
    func previewFile() async {
        guard let kind = filePreviewKind else { return }
        await withFile(reason: "Show the file of “\(title)”") { file in
            guard kind.matches(file.contents) else {
                return FileNotice(text: "The contents do not match the format of the file.", isProblem: true)
            }
            filePreview = FilePreview(title: title, kind: kind, contents: file.contents)
            expire(Self.filePreviewKey) { model in model.filePreview = nil }
            return nil
        }
    }

    func closeFilePreview() {
        filePreview = nil
        expiryTasks[Self.filePreviewKey]?.cancel()
        expiryTasks[Self.filePreviewKey] = nil
    }

    /// Write a copy of the file into the folder that the owner chose, after the owner check. The
    /// folder comes first, so no contents wait in memory or in a temporary file for the choice.
    func exportFile(to folder: URL) async {
        await withFile(reason: "Export the file of “\(title)”") { file in
            do {
                try await Task.detached { try ItemDetailFile.write(file, into: folder) }.value
                return FileNotice(text: "Exported to “\(folder.lastPathComponent)”.", isProblem: false)
            } catch {
                return FileNotice(text: error.localizedDescription, isProblem: true)
            }
        }
    }

    func exportFailed() {
        fileNotice = FileNotice(text: "Apassy could not open the folder.", isProblem: true)
    }

    /// Read the contents after their own owner check and hand them to `use`. The hidden name of the
    /// file is another field with its own check: it is not read, so the file gets the item's title.
    private func withFile(reason: String, _ use: (R9TemplateFile) async -> FileNotice?) async {
        guard let field = fileField, !working.contains(field.name) else { return }
        working.insert(field.name)
        defer { working.remove(field.name) }
        fileNotice = nil
        let name = ItemDetailFile.exportName(title: title, format: fileFormat)
        let asked = stamp
        guard let encoded = await vault.releaseSecret(itemID: id, field: field.name, reason: reason), asked == stamp
        else {
            if asked != stamp {
                fileNotice = FileNotice(text: "The action stopped because the screen changed. Try again.", isProblem: true)
            }
            return
        }
        guard let file = try? R9TemplateFile(name: name, encoded: encoded) else {
            fileNotice = FileNotice(text: "Apassy could not read the stored file.", isProblem: true)
            return
        }
        fileNotice = await use(file)
    }

    private static let filePreviewKey = "file:preview"

    // MARK: Dropping secrets

    /// Forget every revealed value and code: the app left the screen, or the vault locked.
    func dropSecrets() {
        drops += 1
        revealed = [:]
        codes = [:]
        filePreview = nil
        if largeType?.secret == true { largeType = nil }
        for task in expiryTasks.values { task.cancel() }
        expiryTasks = [:]
    }

    private func expire(_ key: String, _ drop: @escaping @MainActor (ItemDetailModel) -> Void) {
        expiryTasks[key]?.cancel()
        let lifetime = revealLifetime
        expiryTasks[key] = Task { [weak self] in
            try? await Task.sleep(for: lifetime)
            guard !Task.isCancelled, let self else { return }
            drop(self)
            self.expiryTasks[key] = nil
        }
    }

    // MARK: Actions

    var isFavorite: Bool { vault.isFavorite(id) }

    func toggleFavorite() { vault.toggleFavorite(id) }

    /// What to tell the owner (`VaultModel.archiveNote`); nil when nothing changed.
    @discardableResult
    func setArchived(_ archived: Bool) async -> String? {
        guard let row = detail?.row, let home = vault.vault?.id else { return nil }
        let note = await vault.archiveNote(row, archived: archived, in: home)
        await load()
        return note
    }

    // MARK: Folder and options

    /// The folder path on the screen: "Acme / Billing", or "No folder".
    var folderLabel: String {
        guard let detail else { return FolderTree.noFolder }
        if let path = detail.folderPath, !path.isEmpty { return path.joined(separator: " / ") }
        return vault.folderTree.pathLabel(detail.folder)
    }

    /// Every folder of the credential with its path, the first one first; "No folder" at the top
    /// level. One folder reads the core's path, as `folderLabel`.
    var folderPlaces: [FolderPlace] {
        guard let detail else { return [FolderPlace(folder: nil, title: FolderTree.noFolder)] }
        let places = vault.folderTree.places(of: detail.row)
        guard places.count < 2 else { return places }
        let known = places.first?.folder ?? (detail.folderPath?.isEmpty == false ? detail.folder : nil)
        return [FolderPlace(folder: known, title: folderLabel)]
    }

    /// What a change of the options weakens, in words, for the question before the owner check. Nil
    /// for a change that weakens nothing: it needs no question, also when it needs the owner.
    func question(for change: OptionQuestion.Change) -> OptionQuestion? {
        guard let detail else { return nil }
        switch change {
        case .alwaysAskOff:
            guard detail.alwaysAsk == true else { return nil }
        case .environment(let new):
            // Every environment but production has the same checks, so only the way out of production,
            // or of an environment that nobody confirmed, loses some.
            let shown = CredentialOptions.shownEnvironment(detail)
            guard new != .production, shown == nil || shown == .production else { return nil }
        }
        return OptionQuestion(change: change, title: title, alwaysAsks: detail.alwaysAsk == true)
    }

    /// The owner said yes to `question`. Nothing happens when it is not true any more: the item
    /// changed while the question was on the screen.
    func apply(_ question: OptionQuestion) async {
        guard self.question(for: question.change) == question else { return }
        switch question.change {
        case .alwaysAskOff: await setAlwaysAsk(false)
        case .environment(let environment): await setEnvironment(environment)
        }
    }

    /// Turn "Always ask me" on at once; turning it off asks the owner first.
    func setAlwaysAsk(_ on: Bool) async {
        guard let detail, let current = detail.alwaysAsk, current != on, !isSavingOptions else { return }
        isSavingOptions = true
        defer { isSavingOptions = false }
        if CredentialOptions.alwaysAskNeedsOwner(from: current, to: on) {
            guard await vault.gate.confirm(reason: OptionQuestion.alwaysAskOffReason(title)) else { return }
        }
        await vault.setItemOptions(id: id, alwaysAsk: on)
        await load()
    }

    /// Set the environment as the owner's answer. A less careful one, and the first one of a
    /// credential without a declaration, ask the owner first; production on a declaration does not.
    func setEnvironment(_ environment: CredentialEnvironment) async {
        guard let detail, !isSavingOptions else { return }
        guard CredentialOptions.shownEnvironment(detail) != environment else { return }
        isSavingOptions = true
        defer { isSavingOptions = false }
        if CredentialOptions.environmentNeedsOwner(detail, to: environment) {
            let reason = OptionQuestion.environmentReason(title, environment)
            guard await vault.gate.confirm(reason: reason) else { return }
        }
        await vault.setItemOptions(id: id, environment: environment)
        await load()
    }

    // MARK: Deletion

    /// A login that signs in with its passkey only has one deletion, the one of its passkey plan. Any
    /// other item has the general one, beside "Remove passkey" when it has a passkey too.
    var offersDelete: Bool { !isPasskeyOnly }

    /// What the general deletion loses, and for whom. `others`: the other people of the vault, or nil
    /// when this iPhone does not know them.
    func deleteMessage(others: Int?) -> String {
        var parts = [
            vault.vault?.isOnlyCopy == true
                ? "This deletes it from the only copy of the vault that Apassy knows."
                : "This deletes it on all devices with this vault, at their next sync."
        ]
        if let loss = peopleLoss(others: others) { parts.append(loss) }
        if let passkey = detail?.passkey { parts.append("Its passkey for \(passkey.rpID) is deleted too.") }
        parts.append("There is no undo.")
        parts.append(
            detail?.row.archived == true ? "To keep it, leave it in the archive." : "To keep it, archive it instead.")
        return parts.joined(separator: " ")
    }

    /// The words of the passkey plan, and the other people when the whole login goes.
    func passkeyMessage(_ plan: PasskeyRemovalPlan, others: Int?) -> String {
        guard plan.deletesLogin, let loss = peopleLoss(others: others) else { return plan.message }
        return "\(plan.message) \(loss)"
    }

    private func peopleLoss(others: Int?) -> String? {
        switch others {
        case 0?: nil
        case 1?: "1 other person with this vault loses it too."
        case let count?: "\(count) other people with this vault lose it too."
        case nil: vault.vault?.isOnlyCopy == true ? nil : "Other people with this vault, if any, lose it too."
        }
    }

    // MARK: The passkey

    /// What removing the passkey does to this item, with the revision on the screen. nil without
    /// a passkey.
    var passkeyRemovalPlan: PasskeyRemovalPlan? { detail.flatMap(PasskeyRemovalPlan.init(detail:)) }

    /// A login that signs in with its passkey only: removing the passkey deletes the item.
    var isPasskeyOnly: Bool { passkeyRemovalPlan?.deletesLogin == true }

    /// Remove the passkey after the owner check, as `plan` said it to the owner. The key is never
    /// read: the core drops it. True when the call succeeded; then `isGone` tells whether the
    /// whole login went.
    func removePasskey(_ plan: PasskeyRemovalPlan) async -> Bool {
        guard plan.itemID == id else { return false }
        let removed = await vault.removePasskey(plan)
        await load()
        return removed
    }

    /// Delete with the revision on the screen. True when it is gone.
    func delete() async -> Bool {
        guard let row = detail?.row else { return false }
        let deleted = await vault.delete(row)
        if !deleted { await load() }
        return deleted
    }
}

/// The question before a change that lets agents use a credential with fewer checks. It comes before
/// Face ID, which can match before the owner reads a reason.
struct OptionQuestion: Equatable {
    enum Change: Equatable {
        case alwaysAskOff
        case environment(CredentialEnvironment)
    }

    let change: Change
    let title: String
    let message: String
    let action: String

    /// - Parameters:
    ///   - title: the name of the item.
    ///   - alwaysAsks: "Always ask me" is on now.
    init(change: Change, title: String, alwaysAsks: Bool) {
        self.change = change
        switch change {
        case .alwaysAskOff:
            self.title = "Turn off “Always ask me” for “\(title)”?"
            message = "Apassy may then allow an agent to use it without asking you. Rules for single agents stay."
            action = "Turn off"
        case .environment(let environment):
            let name = environment.label.lowercased()
            self.title = "Mark “\(title)” as \(name)?"
            message =
                "Production checks will not apply to it. "
                + (alwaysAsks
                    ? "“Always ask me” stays on, so each use still waits for you."
                    : "Apassy may allow more uses by agents without asking you.")
            action = "Mark as \(name)"
        }
    }

    /// The reason of the owner check, which repeats the effect.
    static func alwaysAskOffReason(_ title: String) -> String {
        "Turn off “Always ask me” for “\(title)”. Apassy may then allow a use without asking you."
    }

    static func environmentReason(_ title: String, _ environment: CredentialEnvironment) -> String {
        let mark = "Mark “\(title)” as \(environment.label.lowercased())"
        return environment == .production ? mark : "\(mark). Apassy is less careful with it than with production."
    }
}

// MARK: - Conflict copies

/// Two versions of one item that a sync kept: which one is on the screen, and what differs. Labels
/// only, never a value.
struct ItemConflict: Equatable {
    enum Comparison: Equatable {
        /// The labels of the fields that differ; empty: the values are the same.
        case differs([String])
        /// More than these two hold the same credential, so a difference can come from another item.
        case several
        /// The core does not see them as one credential, so it compared nothing.
        case unknown

        init(_ group: DuplicateGroup?) {
            guard let group else {
                self = .unknown
                return
            }
            self = group.items.count > 2 ? .several : .differs(group.identical ? [] : group.differences)
        }
    }

    /// The screen shows the copy, not the original.
    let isCopy: Bool
    /// This item is in the archive, where a sync puts a conflict copy.
    let isArchived: Bool
    /// nil: the original is not in the vault any more.
    let other: ItemRow?
    /// nil while the core compares them, and for an archived version.
    var comparison: Comparison?

    /// nil for an item without another version that waits. An archived copy waits for nothing, so its
    /// original says nothing about it.
    init?(of id: UInt64, in items: [ItemRow]) {
        guard let row = items.first(where: { $0.id == id }) else { return nil }
        isArchived = row.archived
        if let original = row.conflictOf {
            isCopy = true
            other = items.first { $0.id == original }
        } else if let copy = items.first(where: { $0.conflictOf == id && !$0.archived }) {
            isCopy = false
            other = copy
        } else {
            return nil
        }
    }

    /// Both versions are in the list of Duplicates.
    var canCompare: Bool { comparison != nil && comparison != .unknown }

    var title: String {
        guard isCopy else { return "This is the original" }
        return other.map { "This is a conflict copy of “\($0.title)”" } ?? "This is a conflict copy"
    }

    var message: String {
        guard let other else { return "A sync kept two versions. The original is not in this vault any more." }
        if isCopy, isArchived { return "A sync kept two versions. This one is in the archive." }
        if other.archived { return "A sync kept two versions. The other one is in the archive." }
        let kept = isCopy ? "A sync kept two versions." : "A sync also kept a conflict copy."
        switch comparison {
        case nil: return kept
        case .differs(let labels)? where labels.isEmpty: return "\(kept) Both have the same values."
        case .differs(let labels)?: return "\(kept) Differs: \(labels.joined(separator: ", "))."
        case .several?: return "\(kept) More items hold the same credential."
        case .unknown?: return "\(kept) Apassy cannot say what differs. Open both before you archive one."
        }
    }
}

// MARK: - Structured items

/// A field as the screen names and formats it. `field` keeps the stored name and value, so every
/// action still goes to that one field.
struct ItemDetailRow: Identifiable, Equatable {
    var field: FieldView
    /// The field of the structured type, or nil for any other field.
    var part: R9TemplateField?
    /// A second plain value in the row: the network next to the issuer of a card.
    var aside: String?

    var id: String { field.id }

    /// A stored value for the screen.
    func display(_ value: String) -> String { part?.display(value) ?? value }

    /// The value has paragraphs to read, not a code to compare.
    var isProse: Bool { part?.format == .paragraph }

    /// The validity of the item, when this field is its last month or day.
    func expiry(now: Date = Date()) -> R9TemplateExpiry? {
        switch part?.format {
        case .month, .expiry: R9TemplateExpiry(field.value, now: now)
        default: nil
        }
    }
}

extension ItemDetail {
    /// The rows of the fields. A structured item has the names and the order of its type, then every
    /// other field in the stored order; its marker is in the header, and the contents of a file have
    /// actions and no row. Any other item has its fields as they are.
    var detailRows: [ItemDetailRow] {
        guard let template else { return fields.map { ItemDetailRow(field: $0) } }
        var rest = fields.filter { !($0.name == "service" && !$0.custom && !$0.secret) }
        var main: ItemDetailRow?
        if let index = rest.firstIndex(where: { !$0.custom && $0.name == template.mainName }) {
            var field = rest.remove(at: index)
            field.label = templateLabel(field)
            main = ItemDetailRow(field: field, part: template.main)
        }
        var parts: [ItemDetailRow] = []
        for part in template.fields {
            // As in the editor: a detail with another protection is not the field of the type.
            guard
                let index = rest.firstIndex(where: {
                    $0.custom && $0.label == part.label && $0.secret == part.hidden
                })
            else { continue }
            parts.append(ItemDetailRow(field: rest.remove(at: index), part: part))
        }
        var rows: [ItemDetailRow] = []
        if template == .card, let index = parts.firstIndex(where: { $0.field.label == "Issuer" }) {
            var issuer = parts.remove(at: index)
            if let network = parts.firstIndex(where: { $0.field.label == "Network" }) {
                issuer.aside = parts.remove(at: network).field.value
            }
            rows.append(issuer)
        }
        // The order on the card: the number, the name, then the date.
        if template == .card, let index = parts.firstIndex(where: { $0.field.label == "Cardholder" }) {
            parts.insert(parts.remove(at: index), at: 0)
        }
        if template != .file, let main { rows.append(main) }
        return rows + parts + rest.map { ItemDetailRow(field: $0) }
    }
}

/// Rules of a stored file that need no UI: which contents are safe to show, and how a copy is
/// written.
enum ItemDetailFile {
    /// What the app draws itself. Nothing here runs, loads, or opens anything: a web page, an
    /// office document, or an unknown format has no preview.
    enum Kind: Equatable, Sendable {
        case image, pdf, text

        /// The kind of a stored `Format`, such as `PDF`.
        init?(format: String) {
            switch format.uppercased() {
            case "PNG", "JPG", "JPEG", "GIF", "HEIC", "WEBP": self = .image
            case "PDF": self = .pdf
            case "TXT", "TEXT", "MD", "LOG", "CSV", "TSV", "JSON", "YAML", "YML", "TOML", "INI", "CONF", "ENV",
                "PEM", "CRT", "KEY", "PUB":
                self = .text
            default: return nil
            }
        }

        /// The contents are of this kind. The format is only a label that a member of a shared vault
        /// can set, so the first bytes decide.
        func matches(_ contents: Data) -> Bool {
            let head = [UInt8](contents.prefix(12))
            switch self {
            case .pdf: return head.starts(with: Array("%PDF-".utf8))
            case .text: return ItemDetailFile.text(contents) != nil
            case .image:
                if head.starts(with: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) { return true }
                if head.starts(with: [0xFF, 0xD8, 0xFF]) || head.starts(with: Array("GIF8".utf8)) { return true }
                guard head.count == 12 else { return false }
                let brand = String(decoding: head[8...], as: UTF8.self)
                switch String(decoding: head[4..<8], as: UTF8.self) {
                case "ftyp": return ["heic", "heix", "heim", "heis", "mif1"].contains(brand)
                default: return head.starts(with: Array("RIFF".utf8)) && brand == "WEBP"
                }
            }
        }
    }

    /// Limit text layout to the same 128 KiB as the Mac. Export accepts the full file.
    static func text(_ contents: Data) -> String? {
        guard contents.count <= 128 * 1024, var text = String(data: contents, encoding: .utf8) else { return nil }
        if text.unicodeScalars.first == "\u{FEFF}" { text.unicodeScalars.removeFirst() }
        let isPlain = text.unicodeScalars.allSatisfy {
            $0.properties.generalCategory != .control || $0 == "\n" || $0 == "\r" || $0 == "\t"
        }
        return isPlain ? text : nil
    }

    /// The name of an exported copy: the title of the item with the extension of the format.
    static func exportName(title: String, format: String) -> String {
        let name = String(title.map { (character: Character) -> Character in
            "/\\:".contains(character) ? "-" : character
        })
        let isExtension =
            format != "File" && (1...12).contains(format.utf8.count)
            && format.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) }
        guard isExtension else { return name }
        let suffix = "." + format.lowercased()
        if name.lowercased().hasSuffix(suffix) { return name }
        return (name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "File" : name) + suffix
    }

    /// Write a new file into `folder`, straight to its place. It never replaces a file: a taken name
    /// gets a number. It waits for the provider of the folder, so do not call it on the main actor.
    static func write(_ file: R9TemplateFile, into folder: URL) throws(R9TemplateError) {
        let scoped = folder.startAccessingSecurityScopedResource()
        defer { if scoped { folder.stopAccessingSecurityScopedResource() } }
        let name = file.name as NSString
        let suffix = name.pathExtension.isEmpty ? "" : "." + name.pathExtension
        for number in 1...100 {
            let candidate = number == 1 ? file.name : "\(name.deletingPathExtension) \(number)\(suffix)"
            let target = folder.appendingPathComponent(candidate, isDirectory: false)
            if FileManager.default.fileExists(atPath: target.path) { continue }
            var outcome = Outcome.failed
            var failure: NSError?
            NSFileCoordinator().coordinate(writingItemAt: target, options: [], error: &failure) { place in
                outcome = create(file.contents, at: place)
            }
            switch outcome {
            case .written: return
            case .taken: continue
            case .failed: throw R9TemplateError("Apassy could not write to this folder. Choose another one.")
            }
        }
        throw R9TemplateError("This folder has too many files with the same name. Choose another one.")
    }

    private enum Outcome { case written, taken, failed }

    /// `O_EXCL` creates the file or fails, so a file that appeared meanwhile, or a link, stays as it
    /// is. A copy that was not written completely is removed.
    private static func create(_ contents: Data, at place: URL) -> Outcome {
        let descriptor = place.withUnsafeFileSystemRepresentation { path in
            path.map { open($0, O_WRONLY | O_CREAT | O_EXCL, 0o600) } ?? -1
        }
        guard descriptor >= 0 else { return errno == EEXIST ? .taken : .failed }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        do {
            try handle.write(contentsOf: contents)
            try handle.close()
            return .written
        } catch {
            try? handle.close()
            try? FileManager.default.removeItem(at: place)
            return .failed
        }
    }
}
