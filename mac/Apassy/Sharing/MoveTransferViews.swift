import ApassyMacKit
import SwiftUI

/// The review of a move to another vault, and what the owner must know when it did not finish.
struct MoveTransferReview: View {
    let model: MoveItemModel

    private var destination: String { model.otherVault?.name ?? "" }

    var body: some View {
        if model.sourceRemains {
            let names = R9TransferText.vaults(model.vaultName, destination)
            SharingNote(
                "The move is not complete. The copy is in \(names.destination), but the item is still in "
                    + "\(names.source) with its old access. Finish the move to delete it there. "
                    + "To finish later, move the item to \(names.destination) again.",
                kind: .warning
            )
            MoveTransferSync(model: model, sourceDeleted: false)
        }
        if let preview = model.transferPreview {
            R9TransferReview(preview: preview, sourceName: model.vaultName, destinationName: destination)
                .padding(.top, DS.s3)
        } else if model.isWorking {
            ProgressView("Checking who has access…").controlSize(.small).padding(.vertical, R9.inset)
        }
    }
}

/// The end of a move to another vault: the result on this Mac first, then what the other devices have.
struct MoveTransferResult: View {
    let model: MoveItemModel

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Label("Moved on this Mac", systemImage: "checkmark.circle")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(R9.ok)
            Text(verbatim: model.movedPath ?? model.destinationPath)
                .font(.system(size: 14))
                .foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, DS.s3)
        .accessibilityElement(children: .combine)
        SharingLine()
        MoveTransferSync(model: model)
    }
}

/// The sync of both vaults after a move. `SharingSheets` reads it again while the window is open.
struct MoveTransferSync: View {
    let model: MoveItemModel
    /// False: the source vault still has the item.
    var sourceDeleted = true

    var body: some View {
        if let state = model.sync {
            let names = R9TransferText.vaults(model.vaultName, model.otherVault?.name ?? "")
            let text = VaultTransferSyncText(
                source: names.source, destination: names.destination, sourceDeleted: sourceDeleted
            )
            R9SectionHeader("Sync").padding(.top, DS.s3)
            if case .reported(let sync) = state {
                row(names.destination, status: text.status(destination: sync), state: sync.destination.state)
                row(names.source, status: text.status(source: sync), state: sync.source.state)
                if let reason = text.reason(sync) { SharingNote(reason) }
            }
            SharingNote(text.advice(state), kind: state.isFinished ? .plain : .warning)
            TransferSyncStale(syncs: model.transfer.syncs)
        }
    }

    private func row(_ vault: String, status: String, state: VaultTransferSync.State) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s3) {
                Text(verbatim: vault)
                    .font(.system(size: 14))
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: DS.s2)
                Label(status, systemImage: symbol(state))
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(color(state))
            }
            .frame(minHeight: R9.rowHeight)
            SharingLine()
        }
        .accessibilityElement(children: .combine)
    }

    private func symbol(_ state: VaultTransferSync.State) -> String {
        switch state {
        case .local: "desktopcomputer"
        case .waiting: "clock"
        case .synced: "checkmark.circle"
        case .unknown: "questionmark.circle"
        }
    }

    private func color(_ state: VaultTransferSync.State) -> Color {
        switch state {
        case .local: R9.mut
        case .waiting, .unknown: R9.warn
        case .synced: R9.ok
        }
    }
}

/// Says that the state on screen can be old.
private struct TransferSyncStale: View {
    let syncs: VaultTransferSyncs

    var body: some View {
        if syncs.isStale {
            HStack(spacing: DS.s2) {
                Text(syncs.isPaused
                    ? "Apassy stopped checking. This is the last known state."
                    : "Apassy could not read the sync state. This is the last known state.")
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: DS.s2)
                Button("Check Again") { syncs.checkAgain() }.buttonStyle(R9SecondaryButtonStyle())
            }
            .padding(.vertical, DS.s1)
        }
    }
}

/// The moves that still wait to sync, under the content of the main window. It stays after the dialog
/// closed and while the vault is locked, because the owner must not quit yet. It names no item.
struct TransferSyncBanner: View {
    let syncs: VaultTransferSyncs

    var body: some View {
        if !syncs.waiting.isEmpty {
            VStack(alignment: .leading, spacing: DS.s1) {
                Label(
                    syncs.waiting.count == 1
                        ? "A move between vaults waits to sync"
                        : "\(syncs.waiting.count) moves between vaults wait to sync",
                    systemImage: "clock"
                )
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(R9.warn)
                // The core syncs them in turn, so the first ones are enough here.
                ForEach(syncs.waiting.prefix(2)) { sync in
                    Text(verbatim: line(sync))
                        .font(.system(size: 13))
                        .foregroundStyle(R9.fg)
                        .fixedSize(horizontal: false, vertical: true)
                }
                TransferSyncStale(syncs: syncs)
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s2)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(R9.warningBg)
            .overlay(alignment: .top) { SharingLine() }
            .accessibilityElement(children: .contain)
        }
    }

    private func line(_ sync: VaultTransferSync) -> String {
        let names = R9TransferText.vaults(syncs.name(of: sync.source.vault), syncs.name(of: sync.destination.vault))
        let text = VaultTransferSyncText(source: names.source, destination: names.destination)
        return [text.reason(sync), text.advice(.reported(sync))].compactMap(\.self).joined(separator: " ")
    }
}

struct MoveTransferError: View {
    let error: VaultTransferError

    var body: some View {
        SharingNote(text, kind: error == .cancelled ? .plain : .error)
    }

    private var text: String {
        if case .failed(let failure) = error { return R9TransferText.message(failure) }
        return error.localizedDescription
    }
}

/// The owner check and the progress, in the place of the buttons.
struct MoveTransferProgress: View {
    let model: MoveItemModel

    private var transfer: VaultTransferService { model.transfer }

    var body: some View {
        if let check = transfer.ownerCheck {
            ownerCheck(check).id(check.checkID)
        } else {
            HStack(spacing: DS.s2) {
                ProgressView().controlSize(.small)
                Text(status).font(.system(size: 13)).foregroundStyle(R9.mut)
                Spacer(minLength: DS.s2)
                // After the move starts to write, nothing can stop it.
                Button("Cancel") { Task { await model.stopTransfer() } }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
                    .disabled(!transfer.canCancel)
            }
        }
    }

    private var status: String {
        switch transfer.phase {
        case .checking: "Waiting for your approval…"
        case .verifying: "Checking who has access…"
        case .moving: "Moving the item…"
        case .idle, .preparing, .ready: "Updating the lists…"
        }
    }

    @ViewBuilder private func ownerCheck(_ check: OwnerCheck) -> some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: transfer, label: check.title, simulated: false)
                OwnerCheckStrip(check: check, model: transfer, title: check.title)
            }
        case .passphrase:
            PassphraseRow(action: "Move", check: check, model: transfer)
        case .unknown:
            HStack {
                Spacer()
                Button("Cancel") { Task { await transfer.cancel(checkID: check.checkID) } }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        }
    }
}
