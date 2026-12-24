import ApassyVaultKit
import SwiftUI

/// The move of an item to another unlocked vault: the destination, the full review, the owner check,
/// and the result. `VaultTransferService` does every step; this screen shows its state. Leaving the
/// screen ends the review. A move that runs goes on.
struct R9VaultTransferView: View {
    let vault: VaultModel
    let service: VaultTransferService
    /// The vault of `item`.
    let sourceID: String
    let item: UInt64
    /// The vault that the owner chose in the first step.
    var chosen: String?
    /// Back to the move inside the vault.
    let onBack: () -> Void

    @State private var destinationID: String?
    @State private var place: SharingMoveModel.Destination?
    /// The rows are read again before a new review.
    @State private var isRefreshing = false
    @State private var refresh: Task<Void, Never>?
    @Environment(\.dismiss) private var dismiss

    private enum Stage: Equatable { case choose, review, finished, failed }

    private var stage: Stage {
        switch service.state {
        case .idle, .preparing: .choose
        case .review, .confirming, .moving: .review
        case .finished: .finished
        case .failed: .failed
        }
    }

    private var isPreparing: Bool {
        if case .preparing = service.state { return true }
        return isRefreshing
    }

    private var isMoving: Bool {
        if case .moving = service.state { return true }
        return false
    }

    private var source: LibraryVault? { vault.openVaults.first { $0.id == sourceID } }
    private var row: ItemRow? { source?.items.first { $0.id == item } }
    private var destinations: [LibraryVault] { vault.openVaults.filter { $0.id != sourceID } }

    var body: some View {
        NavigationStack {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .r9BarLine(inset: 0)
                .r9SurfaceBackground()
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    if stage == .choose || stage == .review {
                        ToolbarItem(placement: .topBarLeading) { leading }
                            .sharedBackgroundVisibility(.hidden)
                    }
                    R9CloseButton { if !isMoving { dismiss() } }
                }
        }
        .interactiveDismissDisabled(isMoving)
        .onChange(of: stage) { AccessibilityNotification.ScreenChanged().post() }
        .onChange(of: destinations.map(\.id), initial: true) { _, open in
            // The chosen vault can lock while this screen is open.
            if let destinationID, !open.contains(destinationID) {
                self.destinationID = nil
                place = nil
            }
            if destinationID == nil, let chosen, open.contains(chosen) { destinationID = chosen }
            if destinationID == nil, open.count == 1 { destinationID = open[0] }
        }
        // It does nothing to a move that runs: its result shows when the owner comes back here.
        .onDisappear {
            refresh?.cancel()
            Task { await service.cancel() }
        }
    }

    private var title: String {
        switch stage {
        case .choose: "Move item"
        case .review: "Move between vaults"
        case .finished, .failed: "Move item"
        }
    }

    @ViewBuilder private var leading: some View {
        switch stage {
        case .choose:
            Button("Back", systemImage: "chevron.backward", action: onBack)
        case .review:
            Button("Back", systemImage: "chevron.backward") { Task { await service.cancel() } }
                .disabled(isMoving)
        case .finished, .failed: EmptyView()
        }
    }

    @ViewBuilder private var content: some View {
        switch service.state {
        case .idle, .preparing: choose
        case .review(let review), .confirming(let review), .moving(let review): reviewed(review)
        case .finished(let finished): result(finished)
        case .failed(let request, let problem): failure(request, problem)
        }
    }

    // MARK: The destination

    @ViewBuilder private var choose: some View {
        if let source, let row, !destinations.isEmpty {
            List {
                Group {
                    R9SharingItemIdentity(row: row, detail: CredentialLooks.moveLine(row))
                        .listRowSeparator(.hidden, edges: .top)
                    R9VaultTransferChoice(
                        source: source, destinations: destinations, destinationID: $destinationID, place: $place,
                        onSource: onBack)
                    if let iCloudNote {
                        Label(iCloudNote, systemImage: "icloud.slash")
                            .foregroundStyle(R9.warn)
                    }
                }
                .r9DetailRow()
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .environment(\.defaultMinListRowHeight, R9.rowHeight)
            .disabled(isPreparing)
            .r9Footer {
                footer {
                    Button {
                        if let request = chosenRequest { Task { await service.prepare(request) } }
                    } label: {
                        label("Review move", working: isPreparing ? "Reviewing the move" : nil)
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(isPreparing || chosenRequest == nil)
                    .accessibilityIdentifier("transfer.review")
                }
            }
        } else if source != nil, row != nil {
            ContentUnavailableView(
                "No other vault is unlocked", systemImage: "lock",
                description: Text("Unlock the destination from the vault name on the Vault tab, then move the item."))
        } else {
            ContentUnavailableView(
                "This item is not here", systemImage: "key.slash",
                description: Text("Its vault is locked, or the item was moved or deleted."))
        }
    }

    /// The core refuses these too. Here the owner reads it before the review.
    private func isInICloud(_ id: String) -> Bool {
        vault.vaults.contains { $0.id == id && $0.isICloud }
    }

    private var iCloudNote: String? {
        if isInICloud(sourceID) {
            return "This item is in a vault that syncs with iCloud Drive. \(R9TransferText.iCloudReaders)"
        }
        if let destinationID, isInICloud(destinationID) {
            return "The destination syncs with iCloud Drive. \(R9TransferText.iCloudReaders) "
                + "Choose another destination."
        }
        return nil
    }

    /// The choice, with the revision and the names that the owner sees now.
    private var chosenRequest: VaultTransferRequest? {
        guard let source, let row, let place,
            let destination = destinations.first(where: { $0.id == destinationID }),
            iCloudNote == nil, vault.canSyncForTransfer(destination.id)
        else { return nil }
        if let folder = place.folder, FolderTree(destination.folders).folder(folder) == nil { return nil }
        return VaultTransferRequest(
            sourceVaultID: source.id, sourceVaultName: source.name, destinationVaultID: destination.id,
            destinationVaultName: destination.name, itemID: row.id, revision: row.revision, folder: place.folder)
    }

    // MARK: The review

    private func reviewed(_ review: VaultTransferService.Review) -> some View {
        let finishing = review.preview.finishesEarlier
        let working: String? =
            switch service.state {
            case .confirming: "Waiting for your confirmation"
            case .moving: "Moving the item"
            default: nil
            }
        return ScrollView {
            R9TransferReview(
                preview: review.preview, row: reviewedRow(review.request),
                fromPaths: fromPaths(review.request), sourceName: review.request.sourceVaultName,
                destinationName: review.request.destinationVaultName
            )
            .padding(.horizontal, R9.inset)
            .padding(.bottom, R9.inset)
        }
        // Another review starts at its top.
        .id(review.preview.digest)
        .r9Footer {
            footer {
                if isMoving {
                    Text("Keep Apassy open until the move ends.").font(.subheadline).foregroundStyle(R9.mut)
                }
                Button {
                    Task { await service.confirm(review) }
                } label: {
                    label(finishing ? "Finish move" : "Move entire item", working: working)
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .disabled(working != nil)
                .accessibilityIdentifier("transfer.confirm")
            }
        }
    }

    /// The row of the reviewed item, for its tile; nil when it is not here any more.
    private func reviewedRow(_ request: VaultTransferRequest) -> ItemRow? {
        vault.openVaults.first { $0.id == request.sourceVaultID }?.items.first { $0.id == request.itemID }
    }

    /// Every folder that the item leaves; nil when the item is not here any more.
    private func fromPaths(_ request: VaultTransferRequest) -> [String]? {
        guard let home = vault.openVaults.first(where: { $0.id == request.sourceVaultID }),
            let row = reviewedRow(request)
        else { return nil }
        return FolderTree(home.folders).places(of: row).map(\.title)
    }

    // MARK: The result

    private func result(_ finished: VaultTransferService.Finished) -> some View {
        let request = finished.request
        let names = R9TransferText.vaults(request.sourceVaultName, request.destinationVaultName)
        let isComplete = finished.outcome.state == .moved
        return outcome(
            symbol: isComplete ? "checkmark.circle" : "exclamationmark.triangle", color: isComplete ? R9.ok : R9.warn,
            title: isComplete ? "Moved to \(names.destination)" : "The move is not complete",
            message: isComplete
                ? "The item is no longer in \(names.source)."
                : "The copy is in \(names.destination), but the item is also still in \(names.source) with its old "
                    + "access. Finish the move to delete it from \(names.source)."
        ) {
            earlierNote(request)
            if service.isSettling {
                R9SharingProgress(title: "Syncing the vaults")
            } else if let message = finished.syncMessage {
                R9SharingState(
                    symbol: "arrow.triangle.2.circlepath", title: "The vaults did not finish syncing",
                    message: "The change is saved on this iPhone. Your other devices can still show the old place. "
                        + message)
            }
        } actions: {
            if isComplete {
                Button("Done") { dismiss() }
                    .buttonStyle(R9PrimaryButtonStyle())
            } else {
                Button {
                    again(request)
                } label: {
                    label("Review and finish move", working: isRefreshing ? "Reading the vaults" : nil)
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .disabled(isRefreshing || service.isSettling)
                Button("Not now") { dismiss() }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        }
    }

    private func failure(_ request: VaultTransferRequest, _ problem: VaultTransferService.Problem) -> some View {
        let isUnknown = problem.mayHaveChangedVaults
        return outcome(
            symbol: "exclamationmark.triangle", color: isUnknown ? R9.warn : R9.bad,
            title: isUnknown ? "Check both vaults" : "The item did not move", message: Self.message(problem)
        ) {
            earlierNote(request)
            R9SharingFact("From", request.sourceVaultName)
            R9SharingFact("To", request.destinationVaultName)
        } actions: {
            if isUnknown {
                // No new try from here: the owner looks in both vaults first.
                Button("Done") { dismiss() }
                    .buttonStyle(R9PrimaryButtonStyle())
            } else {
                if Self.canReviewAgain(problem) {
                    Button {
                        again(request)
                    } label: {
                        label("Review again", working: isRefreshing ? "Reading the vaults" : nil)
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(isRefreshing || service.isSettling)
                }
                Button("Choose another destination") { chooseAgain() }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(isRefreshing)
            }
        }
    }

    /// A lock can cover the result of a move. It shows here later, also when another item is open.
    @ViewBuilder private func earlierNote(_ request: VaultTransferRequest) -> some View {
        if request.itemID != item || request.sourceVaultID != sourceID {
            R9SharingState(
                symbol: "clock", title: "This is an earlier move",
                message: "It is about another item, not the one that you opened now.")
        }
    }

    private static func message(_ problem: VaultTransferService.Problem) -> String {
        switch problem {
        case .failure(let failure): R9TransferText.message(failure)
        case .notStarted(let message): message
        case .expired:
            "This review was open for too long. Nothing changed in either vault. Review the move again."
        case .unconfirmed:
            R9TransferText.message(VaultTransferFailure(reason: .unconfirmed, message: ""))
        }
    }

    /// The same move can work after a new review. A refusal or a missing folder needs a change first.
    private static func canReviewAgain(_ problem: VaultTransferService.Problem) -> Bool {
        guard case .failure(let failure) = problem else { return true }
        return switch failure.reason {
        case .locked, .audience, .changed, .vault: true
        case .sameVault, .folderGone, .refused, .unconfirmed, .unknown: false
        }
    }

    /// A new review of the same move, from rows that are read again. The old review confirms nothing.
    private func again(_ request: VaultTransferRequest) {
        guard !isRefreshing else { return }
        isRefreshing = true
        refresh = Task {
            defer { isRefreshing = false }
            await vault.reloadAfterTransfer()
            // The owner left: no review starts that nobody sees.
            guard !Task.isCancelled else { return }
            let open = vault.openVaults
            guard let home = open.first(where: { $0.id == request.sourceVaultID }),
                let row = home.items.first(where: { $0.id == request.itemID }),
                let target = open.first(where: { $0.id == request.destinationVaultID })
            else {
                // The first step says what is missing.
                await service.cancel()
                return
            }
            await service.prepare(
                VaultTransferRequest(
                    sourceVaultID: home.id, sourceVaultName: home.name, destinationVaultID: target.id,
                    destinationVaultName: target.name, itemID: row.id, revision: row.revision, folder: request.folder))
        }
    }

    private func chooseAgain() {
        guard !isRefreshing else { return }
        isRefreshing = true
        refresh = Task {
            defer { isRefreshing = false }
            await vault.reloadAfterTransfer()
            // The owner left: no review starts that nobody sees.
            guard !Task.isCancelled else { return }
            place = nil
            await service.cancel()
        }
    }

    // MARK: Parts

    private func outcome<Details: View, Actions: View>(
        symbol: String, color: Color, title: String, message: String,
        @ViewBuilder details: () -> Details, @ViewBuilder actions: () -> Actions
    ) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Image(systemName: symbol)
                    .font(.largeTitle)
                    .foregroundStyle(color)
                    .accessibilityHidden(true)
                Text(verbatim: title)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(R9.fg)
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: message).foregroundStyle(R9.fg)
                details()
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(R9.inset)
        }
        .r9Footer { footer(actions) }
    }

    private func footer<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 12) { content() }
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder private func label(_ title: String, working: String?) -> some View {
        if let working {
            ProgressView().tint(.white).accessibilityLabel(working)
        } else {
            Text(verbatim: title)
        }
    }
}
