import ApassyVaultKit
import SwiftUI

/// "Move item" inside the vault, as a sheet: the folder that the item leaves, the destination with
/// full paths, then a review with the consequences by name. One folder changes; the others stay.
struct R9MoveItemView: View {
    @State private var model: SharingMoveModel
    /// Opens the move to the chosen vault, which is a separate flow. Nil: there is no other vault.
    private let otherVault: ((String) -> Void)?
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss

    /// `from` is the folder on the screen that opened the move; nil when it shows no folder.
    init(vault: VaultModel, item: UInt64, from: String?, otherVault: ((String) -> Void)? = nil) {
        _model = State(initialValue: SharingMoveModel(vault: vault, item: item, from: from))
        self.otherVault = otherVault
    }

    var body: some View {
        NavigationStack {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .r9BarLine(inset: 0)
                .r9SurfaceBackground()
                .navigationTitle(review == nil ? "Move item" : "Review move")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    if review != nil {
                        ToolbarItem(placement: .topBarLeading) {
                            R9BackButton { model.back() }
                                .disabled(model.isWorking)
                        }
                        .sharedBackgroundVisibility(.hidden)
                    }
                    R9CloseButton { if !model.isWorking { dismiss() } }
                }
        }
        .interactiveDismissDisabled(model.isWorking)
        .onChange(of: vault.itemsVersion) { model.vaultDidChange() }
        // VoiceOver starts at the top of the new step.
        .onChange(of: review == nil) { AccessibilityNotification.ScreenChanged().post() }
        .onChange(of: model.message) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
    }

    /// The review on the screen, also while the vault reloads after the move.
    private var review: MoveReview? {
        switch model.step {
        case .review(let review), .moved(let review): review
        case .choose, .gone: nil
        }
    }

    @ViewBuilder
    private var content: some View {
        if !model.isSupported {
            ContentUnavailableView(
                "Moving is not available", systemImage: "folder",
                description: Text("This version of Apassy cannot review a move."))
        } else if model.step != .gone, let row = model.row {
            List {
                Group {
                    R9SharingItemIdentity(row: row, detail: CredentialLooks.moveLine(row))
                        .listRowSeparator(.hidden, edges: .top)
                    if let review {
                        R9MoveReview(review: review, people: model.people, vaultName: vault.vault?.name ?? "")
                    } else {
                        R9MoveChoice(model: model, vaultID: vault.vault?.id, vaultName: vault.vault?.name ?? "", otherVault: otherVault)
                    }
                }
                .r9DetailRow()
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .environment(\.defaultMinListRowHeight, R9.rowHeight)
            .disabled(model.isWorking)
            // The two steps are two lists: the review starts at its top.
            .id(review == nil)
            .r9Footer { footer }
            .task(id: review) { if review != nil { await model.loadPeople() } }
        } else {
            ContentUnavailableView(
                "This item is not in the vault", systemImage: "trash",
                description: Text("It was deleted on this iPhone or on a Mac."))
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let message = model.message {
                Label(message, systemImage: "exclamationmark.triangle")
                    .font(.subheadline)
                    .foregroundStyle(R9.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let missing {
                Text(missing)
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("move.missing")
            }
            Button {
                Task { if review == nil { await model.review() } else { await move() } }
            } label: {
                if model.isWorking {
                    ProgressView()
                        .tint(.white)
                        .accessibilityLabel(review == nil ? "Reviewing the move" : "Moving the item")
                } else {
                    Text(review == nil ? "Review move" : "Move item")
                }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(model.isWorking || (review == nil && !model.canReview))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// The choice that "Review move" waits for.
    private var missing: String? {
        guard review == nil, !model.isWorking, !model.canReview else { return nil }
        if model.needsSource { return "Choose a folder under “Move from”." }
        return model.destination == nil ? "Choose a destination folder." : nil
    }

    private func move() async {
        guard let review, await model.confirm() else { return }
        Toast.shared.show("Moved to \(SharingText.destination(review))")
        dismiss()
    }
}

/// The folder that the item leaves, and the destination.
private struct R9MoveChoice: View {
    let model: SharingMoveModel
    let vaultID: String?
    let vaultName: String
    let otherVault: ((String) -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            R9SectionHeader("Move from")
            if model.sources.count > 1 {
                Menu {
                    ForEach(model.sources) { place in
                        if let folder = place.folder {
                            Button {
                                model.choose(source: folder)
                            } label: {
                                if model.source == folder {
                                    Label(place.title, systemImage: "checkmark")
                                } else {
                                    Text(verbatim: place.title)
                                }
                            }
                        }
                    }
                } label: {
                    sourceField(chooses: true)
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .accessibilityLabel("Move from, \(model.sourceTitle)")
                .accessibilityHint("The item stays in its other folders")
            } else {
                sourceField(chooses: false)
            }
        }
        .padding(.vertical, 4)
        .listRowSeparator(.hidden, edges: .bottom)
        if let otherVault {
            R9MoveVaults(selection: vaultID) { id in
                if id != vaultID { otherVault(id) }
            }
        }
        R9SectionHeader("Destination folder")
            .listRowSeparator(.hidden, edges: .bottom)
        ForEach(model.choices) { choice in
            R9MoveDestinationRow(choice: choice, isSelected: model.destination == choice.destination) {
                model.choose(choice.destination)
            }
        }
    }

    /// "Studio / Atlas / Billing" in a field.
    private func sourceField(chooses: Bool) -> some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        let path = model.needsSource ? model.sourceTitle : "\(vaultName) / \(model.sourceTitle)"
        return HStack(spacing: 12) {
            Text(verbatim: path)
                .foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if chooses {
                Image(systemName: "chevron.down").font(.footnote).foregroundStyle(R9.mut).accessibilityHidden(true)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(minHeight: 44)
        .background(R9.raised, in: shape)
        .overlay { shape.strokeBorder(R9.edge, lineWidth: 1) }
        .contentShape(.rect)
    }
}

/// A destination with its full path. The places of the item are there, but nobody can choose them.
private struct R9MoveDestinationRow: View {
    let choice: SharingMoveModel.Choice
    let isSelected: Bool
    let select: () -> Void

    var body: some View {
        if choice.isCurrent {
            // No button: a disabled one is too pale to read.
            row.accessibilityElement(children: .combine)
        } else {
            Button(action: select) { row.contentShape(.rect) }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
        }
    }

    private var row: some View {
        HStack(spacing: R9RowIcon.spacing) {
            Group {
                R9RowIcon("folder", color: isSelected ? R9.link : R9.fg)
                Text(verbatim: choice.title)
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .opacity(choice.isCurrent ? 0.7 : 1)
            if choice.isCurrent {
                Text("Current").font(.subheadline).foregroundStyle(R9.mut)
            } else if isSelected {
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(R9.link)
                    .accessibilityHidden(true)
            }
        }
        .frame(minHeight: 40)
    }
}

/// The paths and the consequences of the move, all in words.
private struct R9MoveReview: View {
    let review: MoveReview
    let people: SharingPeople
    let vaultName: String

    var body: some View {
        R9MovePaths(title: "From", vaultName: vaultName, paths: [SharingText.source(review)])
        R9MovePaths(title: "To", vaultName: vaultName, paths: [SharingText.destination(review)])
        VStack(alignment: .leading, spacing: 4) {
            Text("Folder access").fontWeight(.semibold).foregroundStyle(R9.fg).accessibilityAddTraits(.isHeader)
            if !review.stays.isEmpty {
                Text("Also stays in \(review.stays.map(\.label).formatted(.list(type: .and))).")
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .listRowSeparator(.hidden, edges: .bottom)
        ForEach(others) { person in
            HStack(spacing: 12) {
                R9Avatar(name: person.name)
                Text(verbatim: SharingText.name(person)).foregroundStyle(R9.fg)
                    .frame(maxWidth: .infinity, alignment: .leading)
                // People have the whole vault: a move inside it takes nothing from them.
                Text("Keep access").font(.subheadline).foregroundStyle(R9.mut)
            }
            .accessibilityElement(children: .combine)
        }
        ForEach(SharingText.impacts(review, people: people)) { impact in
            R9SharingState(symbol: impact.symbol, title: impact.title, message: impact.detail)
        }
    }

    /// The people of a list that Apassy Connect gave; the words below say it in every other case.
    private var others: [SharingPerson] {
        guard case .people(let people, _) = people else { return [] }
        return people.filter { !$0.isMe }
    }
}

#if DEBUG
#Preview("Move item") {
    R9MovePreview()
}

#Preview("Move item · Dark") {
    R9MovePreview().preferredColorScheme(.dark)
}

/// The screen over the preview vault, with synthetic people and links.
private struct R9MovePreview: View {
    @State private var vault: VaultModel?

    var body: some View {
        Group {
            if let vault {
                R9MoveItemView(vault: vault, item: 100, from: nil).environment(vault)
            } else {
                ProgressView()
            }
        }
        .task {
            let service = PreviewVaultService(empty: false, unlocked: true)
            await service.setSharing(links: R9SharingSamples.links, connect: R9SharingSamples.connect)
            let model = R9SharingSamples.vault(service)
            await model.start()
            vault = model
        }
    }
}
#endif
