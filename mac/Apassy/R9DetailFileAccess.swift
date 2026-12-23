import ApassyMacKit
import Foundation
import Observation

/// One use of a stored file: the owner check for its contents, then a preview or an export.
///
/// The reveal of `ItemEditModel` stays the authority for a preview. The model wipes it on lock, on
/// another item or revision, and when its time ends, and the preview is gone with it. An export asks
/// for the place first, so the contents are in memory only from the owner check to the write.
@MainActor @Observable
final class R9DetailFileAccess {
    enum Purpose: Equatable {
        case preview
        case export(URL)
    }

    struct Notice: Equatable {
        let text: String
        let isProblem: Bool
    }

    private enum Phase {
        case idle
        case waiting(Purpose)
        case opening(RevealedSecrets)
        case open(RevealedSecrets, R9DetailFilePreview)
        case saving
    }

    private(set) var notice: Notice?
    private var phase = Phase.idle
    /// Changes when the work so far is no longer wanted.
    @ObservationIgnored private var turn = 0
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private let isActive: @MainActor () -> Bool

    /// `isActive`: the app is in front. A preview never opens behind another app.
    init(isActive: @escaping @MainActor () -> Bool) {
        self.isActive = isActive
    }

    var isBusy: Bool {
        if case .idle = phase { false } else { true }
    }

    /// The contents on the screen. A view reads them here each time and keeps no copy.
    func preview(in model: ItemEditModel) -> R9DetailFilePreview? {
        guard case .open(let revealed, let preview) = phase, model.revealed === revealed else { return nil }
        return preview
    }

    /// Ask the owner for the contents of the file, and for no other field.
    func start(_ purpose: Purpose, item: ItemDetails, model: ItemEditModel) async {
        guard case .idle = phase, !model.isWorking, item.template == .file else { return }
        notice = nil
        // The owner is not asked for an export that cannot happen. The write checks again.
        if case .export(let url) = purpose, R9DetailFileWriter.isTaken(url) {
            notice = Self.notice(for: .taken)
            return
        }
        // No suspension from here until the model works on the reveal, so `update` cannot take an
        // earlier result for this one.
        model.hide()
        phase = .waiting(purpose)
        let turn = turn
        await model.reveal(id: item.id, revision: item.revision, field: R9Template.file.mainName)
        guard turn == self.turn else { return }
        update(item: item, model: model)
    }

    /// Follow the model. Call it when its status or its reveal changes.
    func update(item: ItemDetails, model: ItemEditModel) {
        switch phase {
        case .idle, .saving:
            return
        case .opening(let revealed), .open(let revealed, _):
            if model.revealed !== revealed { discard(model) }
        case .waiting(let purpose):
            guard !model.isWorking else { return }
            guard case .done(let attempt) = model.status, attempt.id == item.id, attempt.outcome == .revealed,
                let revealed = model.revealed
            else {
                // The card shows the message of a failed owner check.
                phase = .idle
                return
            }
            use(revealed, for: purpose, item: item, model: model)
        }
    }

    /// Drop the contents that are in memory. An owner check that still runs has none, and an export
    /// that the owner approved finishes.
    func discardContents(_ model: ItemEditModel) {
        switch phase {
        case .opening, .open: discard(model)
        case .idle, .waiting, .saving: return
        }
    }

    /// Stop, and drop everything. The view uses it for another item or revision and when it goes away.
    func reset(_ model: ItemEditModel?) {
        discard(model)
        notice = nil
    }

    private func discard(_ model: ItemEditModel?) {
        turn += 1
        task?.cancel()
        task = nil
        switch phase {
        case .opening(let revealed), .open(let revealed, _):
            revealed.wipe()
            if let model, model.revealed === revealed { model.hide() }
        case .idle, .waiting, .saving:
            break
        }
        phase = .idle
    }

    private func use(_ revealed: RevealedSecrets, for purpose: Purpose, item: ItemDetails, model: ItemEditModel) {
        if purpose == .preview, !isActive() {
            stop(model, "Apassy was in the background, so it did not open the file. Try again.")
            return
        }
        let file: R9TemplateFile
        do throws(R9TemplateError) {
            file = try Self.file(of: item, revealed: revealed)
        } catch {
            stop(model, error.message)
            return
        }
        switch purpose {
        case .preview: read(file, revealed: revealed, model: model)
        case .export(let url): save(file, to: url, model: model)
        }
    }

    private func read(_ file: R9TemplateFile, revealed: RevealedSecrets, model: ItemEditModel) {
        phase = .opening(revealed)
        let turn = turn
        task = Task { [weak self] in
            let reading = Task.detached(priority: .userInitiated) { () -> Result<R9DetailFilePreview, R9DetailFileError> in
                do throws(R9DetailFileError) {
                    return .success(try R9DetailFileReader.preview(file.contents))
                } catch {
                    return .failure(error)
                }
            }
            let result = await withTaskCancellationHandler { await reading.value } onCancel: { reading.cancel() }
            guard let self, turn == self.turn else { return }
            task = nil
            guard model.revealed === revealed else {
                discard(model)
                return
            }
            switch result {
            case .success(let preview): phase = .open(revealed, preview)
            case .failure(let error): stop(model, error.message)
            }
        }
    }

    private func save(_ file: R9TemplateFile, to url: URL, model: ItemEditModel) {
        phase = .saving
        model.hide()
        let turn = turn
        task = Task { [weak self] in
            let outcome = await Task.detached(priority: .userInitiated) {
                R9DetailFileWriter.write(file.contents, to: url)
            }.value
            guard let self, turn == self.turn else { return }
            task = nil
            phase = .idle
            notice = Self.notice(for: outcome)
        }
    }

    private static func notice(for outcome: R9DetailFileWriter.Outcome) -> Notice {
        switch outcome {
        case .written:
            Notice(text: "Exported. The copy is not encrypted.", isProblem: false)
        case .taken:
            Notice(
                text: "This name is already in use there. Apassy did not change that file. Export again with a new name.",
                isProblem: true
            )
        case .failed:
            Notice(text: "Apassy could not save the file there. Export again to another place.", isProblem: true)
        case .incomplete:
            Notice(
                text: "Apassy could not save the whole file. Delete the incomplete copy, then export again.",
                isProblem: true
            )
        }
    }

    private func stop(_ model: ItemEditModel, _ message: String) {
        model.hide()
        phase = .idle
        notice = Notice(text: message, isProblem: true)
    }

    /// The file from a reveal of its contents. The protected name is not read, even if it is there.
    static func file(of item: ItemDetails, revealed: RevealedSecrets) throws(R9TemplateError) -> R9TemplateFile {
        guard item.template == .file, revealed.id == item.id,
            let encoded = revealed.withValue(R9Template.file.mainName, { String(decoding: $0, as: UTF8.self) })
        else { throw R9TemplateError("Apassy could not read the stored file.") }
        return try R9TemplateFile(name: R9DetailFileName.suggested(for: item), encoded: encoded)
    }
}
