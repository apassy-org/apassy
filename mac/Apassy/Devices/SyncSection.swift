import ApassyMacKit
import SwiftUI

struct SyncSection: View {
    var accountActionsAvailable = ConnectRoot.isAvailable
    @Environment(DevicesModel.self) private var model: DevicesModel?
    @Environment(SettingsModel.self) private var settings: SettingsModel?
    @Environment(AppRouter.self) private var router: AppRouter?
    @Environment(\.devicesAccount) private var account
    @State private var entry: Entry?
    @State private var chooseFolder = false
    @State private var attemptedPlace: SyncModel.Place?
    @State private var placeProblem: PlaceProblem?
    @State private var offersPlaces = false

    enum Entry: Identifiable {
        case passphrase(VaultSyncRow)
        case off(VaultSyncRow)
        case switchPlace(VaultSyncRow, SyncModel.Place)
        case review(SyncChoice)

        var id: String {
            switch self {
            case .passphrase: "passphrase"
            case .off: "off"
            case .switchPlace: "switch"
            case .review: "review"
            }
        }
    }

    private struct PlaceProblem {
        let reason: String?
    }

    var body: some View {
        if let model {
            let controls = model.syncControls
            Section {
                if let snapshot = model.sync {
                    if snapshot.vaults.isEmpty {
                        Text("No vaults").foregroundStyle(R9.mut)
                    }
                    ForEach(snapshot.vaults) { row in
                        syncRow(row, model: model)
                    }
                } else if model.syncFailure == nil {
                    ProgressView().controlSize(.small)
                }
                if let problem = placeProblem {
                    placeFeedback(problem)
                } else if entry == nil, let failure = controls.failure, failure.code != "cancelled" {
                    DeviceFeedback(text: deviceDisplayText(failure.message))
                    if failure.code == "plan_needed", accountActionsAvailable {
                        Button("Choose a Plan…") { showAccount() }
                    } else if ["signed_out", "account"].contains(failure.code), accountActionsAvailable {
                        Button("Go to Account") { showAccount() }
                    } else if let attemptedPlace {
                        Button("Try Again") { Task { await controls.turnOn(attemptedPlace) } }
                    } else {
                        Button("Try Again") { Task { await controls.retry() } }
                    }
                } else if entry == nil, let failure = model.syncFailure {
                    DeviceFeedback(text: deviceDisplayText(failure.message))
                    if model.sync == nil {
                        Button("Try Again") {
                            model.clearSyncFeedback()
                            Task { await model.loadSync() }
                        }
                    }
                }
            } header: {
                R9SectionHeader("Sync")
            }
            .task { await model.showSync() }
            .onDisappear {
                model.hideSync()
                entry = nil
            }
            .onChange(of: controls.sessionRevision) {
                entry = nil
                attemptedPlace = nil
                placeProblem = nil
            }
            .onChange(of: settings?.snapshot?.vault?.name) { _, name in
                if name == nil { entry = nil }
            }
            .sheet(item: $entry, onDismiss: { controls.closeSheet() }) { entry in
                switch entry {
                case .passphrase(let row):
                    syncPassphrase(row, model: model)
                default:
                    SyncDecisionSheet(entry: entry, controls: controls) {
                        self.entry = nil
                    }
                }
            }
            .fileImporter(isPresented: $chooseFolder, allowedContentTypes: [.folder]) { result in
                guard case .success(let url) = result, let row = model.sync?.vaults.first(where: { $0.id == controls.vault }) else { return }
                select(.folder(url.path), row: row, controls: controls)
            }
        }
    }

    private func syncRow(_ row: VaultSyncRow, model: DevicesModel) -> some View {
        let controls = model.syncControls
        let current = controls.vault == row.id
        return VStack(alignment: .leading, spacing: DS.s2) {
            LabeledContent {
                VStack(alignment: .trailing, spacing: DS.s2) {
                    if entry == nil, placeProblem == nil,
                       controls.failure == nil || controls.failure?.code == "cancelled" {
                        // The time matters for `checking_devices`: Try Again comes after ten minutes.
                        TimelineView(.periodic(from: .now, by: 30)) { context in
                            if current, let action = controls.action(for: row, now: context.date) {
                                stateAction(action, row: row, model: model)
                                    .disabled(controls.busy || model.syncAction != nil)
                            } else if controls.options == nil {
                                legacyAction(row, model: model)
                            }
                        }
                    }
                }
            } label: {
                // The state is a badge next to the name, never in the column of the action button.
                HStack(spacing: DS.s2) {
                    Text(deviceDisplayText(row.name))
                    // A copy that waits for a decision is a warning whatever status the row has.
                    Tag(text: deviceDisplayText(row.tag),
                        tone: current && controls.choice != nil ? .warning : syncTone(row.status))
                }
                if let place = row.place { Text(deviceDisplayText(row.kind == .relay ? "Your server" : place)) }
                Text(deviceDisplayText(row.text))
                if let at = row.at { Text("Last sync \(syncDate(at))") }
                // Only an account has backups. `at` is the time of the sync, never of a backup.
                if let state = account?.snapshot?.state, DeviceSetup.current(account: state) == .connect,
                   let note = row.backupNote {
                    Text(note)
                }
                if !current, controls.options != nil { Text("Open this vault to change its sync.") }
            }
            if current, let options = controls.options {
                if options.shared {
                    Label { Text("This vault is shared. You cannot change this here yet.") } icon: { Icon(name: "users") }
                        .font(.callout)
                        .foregroundStyle(R9.mut)
                }
                placePicker(row, model: model, options: options)
                if controls.busy, entry == nil {
                    HStack {
                        ProgressView(controls.cancelling ? "Cancelling…" : "Setting up sync…").controlSize(.small)
                        Spacer()
                        Button("Cancel") { Task { await controls.cancel() } }.disabled(controls.cancelling)
                    }
                }
            }
        }
    }

    private func placePicker(_ row: VaultSyncRow, model: DevicesModel, options: SyncOptions) -> some View {
        let controls = model.syncControls
        return LabeledContent {
            Menu {
                Button { selectOff(row, controls: controls) } label: {
                    placeLabel("Off", selected: row.kind == .off)
                }
                // A shared vault can only turn sync off; it cannot change its place yet.
                if !options.shared {
                    ForEach(options.places) { place in
                        Button { pick(place, row: row, controls: controls) } label: {
                            placeLabel(placeName(place), selected: options.current == place.id)
                        }
                        .help(placeRestriction(place) ?? "")
                        .disabled(!place.available && !["account", "plan"].contains(place.reason ?? ""))
                    }
                    Button("Choose Folder…") { chooseFolder = true }
                }
            } label: {
                Text(currentPlaceName(row, options: options))
            }
            .menuStyle(.borderedButton)
            .accessibilityLabel("Sync place")
            .accessibilityValue(currentPlaceName(row, options: options))
            // A shared vault offers only Off (see `SyncModel.canTurnOff`).
            .disabled(!controls.canTurnOff || controls.busy || (options.shared && row.kind == .off))
        } label: {
            Text("Sync place")
            ForEach(options.shared ? [] : options.places) { place in
                if let restriction = placeRestriction(place) {
                    Text("\(placeName(place)): \(restriction)")
                }
            }
        }
    }

    private func syncTone(_ status: VaultSyncStatus) -> Tone {
        switch status {
        case .upToDate: .success
        case .off, .syncing, .waiting, .waitingForDevice, .offline, .unknown: .neutral
        default: .warning
        }
    }

    private func currentPlaceName(_ row: VaultSyncRow, options: SyncOptions) -> String {
        if let place = options.places.first(where: { $0.id == options.current }) { return placeName(place) }
        return deviceDisplayText(row.kind == .relay ? "Your server" : row.place ?? "Off")
    }

    /// A vault that syncs through the owner's own server shows that place by its role, not by the server's name.
    private func placeName(_ place: SyncPlace) -> String {
        place.kind == "relay" ? "Your server" : deviceDisplayText(place.name)
    }

    private func placeRestriction(_ place: SyncPlace) -> String? {
        guard !place.available else { return nil }
        switch place.reason {
        case "relay": return "Turn off sync for this vault first. Then turn it on with Apassy Connect."
        case "account", "plan": return nil
        default: return "Not available for this vault."
        }
    }

    private func placeLabel(_ name: String, selected: Bool) -> some View {
        Label { Text(name) } icon: { if selected { Icon(name: "check") } }
    }

    private func selectOff(_ row: VaultSyncRow, controls: SyncModel) {
        guard row.kind != .off else { return }
        placeProblem = nil
        attemptedPlace = nil
        controls.prepareTurnOff()
        // The sheet starts the check when it appears.
        entry = .off(row)
    }

    private func pick(_ place: SyncPlace, row: VaultSyncRow, controls: SyncModel) {
        controls.clearFailure()
        if place.available {
            select(.known(place.id), row: row, controls: controls)
        } else {
            placeProblem = PlaceProblem(reason: place.reason)
        }
    }

    private func select(_ place: SyncModel.Place, row: VaultSyncRow, controls: SyncModel) {
        if case .known(let id) = place, id == controls.selectedPlace { return }
        placeProblem = nil
        controls.clearFailure()
        attemptedPlace = place
        if row.kind == .off {
            Task { await controls.turnOn(place) }
        } else {
            entry = .switchPlace(row, place)
        }
    }

    @ViewBuilder
    private func placeFeedback(_ problem: PlaceProblem) -> some View {
        switch problem.reason {
        case "account":
            DeviceFeedback(text: "Apassy Connect needs an account.")
            if accountActionsAvailable { Button("Set Up Account…") { showAccount() } }
        case "plan":
            DeviceFeedback(text: "Choose a plan to sync through Apassy Connect.")
            if accountActionsAvailable { Button("Choose a Plan…") { showAccount() } }
        default:
            DeviceFeedback(text: "This sync place is unavailable.")
        }
    }

    @ViewBuilder
    private func stateAction(_ action: SyncModel.Action, row: VaultSyncRow, model: DevicesModel) -> some View {
        let controls = model.syncControls
        switch action {
        case .now:
            Button("Sync Now") { Task { await model.syncNow(row.id) } }
        case .retry:
            Button("Try Again") { Task { await controls.retry() } }
        case .passphrase:
            Button("Enter Passphrase…") { showPassphrase(row, model: model) }
        case .review, .replace:
            if let choice = controls.choice {
                Button(action == .review ? "Review…" : "Replace with This Mac’s Vault…") {
                    entry = .review(choice)
                }
            }
        case .again:
            Button("Sync Again") {
                if let choice = controls.choice { Task { await controls.resolve("again", choice: choice) } }
            }
        case .finish:
            if let choice = controls.choice {
                HStack(spacing: DS.s1) {
                    Button("Try Again") { Task { await controls.resolve("finish", choice: choice) } }
                    if choice.options.contains("undo") {
                        Menu {
                            Button("Undo the Move…") { entry = .review(choice) }
                        } label: {
                            Icon(name: "ellipsis").frame(width: DS.iconButton, height: DS.iconButton)
                                .contentShape(Rectangle())
                        }
                        .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
                        .foregroundStyle(R9.mut)
                        .accessibilityLabel("More options for the move")
                    }
                }
            }
        case .off:
            Button("Turn Off Sync") { selectOff(row, controls: controls) }
        case .choosePlace:
            Button("Choose Another Place") { offersPlaces = true }
                .popover(isPresented: $offersPlaces) {
                    if let options = controls.options {
                        placePicker(row, model: model, options: options).padding(DS.s4)
                    }
                }
        case .account:
            if accountActionsAvailable { Button("Go to Account") { showAccount() } }
        }
    }

    private func showAccount() {
        placeProblem = nil
        router?.openSettings(section: "connect")
    }

    @ViewBuilder
    private func legacyAction(_ row: VaultSyncRow, model: DevicesModel) -> some View {
        // The core's ID marks the open vault; names can repeat.
        if row.status == .needsPassphrase, model.sync?.current == row.id {
            Button("Enter Passphrase…") { showPassphrase(row, model: model) }
                .disabled(model.syncAction != nil)
        } else if row.canSyncNow {
            Button("Sync Now") { Task { await model.syncNow(row.id) } }
                .disabled(model.syncAction != nil)
        }
    }

    private func showPassphrase(_ row: VaultSyncRow, model: DevicesModel) {
        model.clearSyncFeedback()
        entry = .passphrase(row)
    }

    private func syncPassphrase(_ row: VaultSyncRow, model: DevicesModel) -> some View {
        DeviceFlowSheet(title: "Enter the new sync passphrase", icon: "lock") {
            Text("Use the new passphrase for the sync copy of \(deviceDisplayText(row.name)).")
        } tray: {
            PassphraseRow(
                action: "Use Passphrase", error: model.syncFailure.map { deviceDisplayText($0.message) },
                isWorking: model.syncAction != nil,
                submit: { secret in
                    let revision = model.syncControls.sessionRevision
                    Task {
                        if await model.syncPassphrase(row.id, passphrase: secret),
                           revision == model.syncControls.sessionRevision {
                            entry = nil
                        }
                    }
                },
                cancel: {
                    model.clearSyncFeedback()
                    entry = nil
                }
            )
            .id(model.syncControls.sessionRevision)
        }
    }
}

struct SyncDecisionSheet: View {
    let entry: SyncSection.Entry
    let controls: SyncModel
    let close: () -> Void
    @State private var deleteCopy = false
    @State private var submitted = false
    // The copy this sheet shows. The live choice in `controls` can change or end while it is open.
    @State private var reviewed: SyncChoice?

    init(entry: SyncSection.Entry, controls: SyncModel, close: @escaping () -> Void) {
        self.entry = entry
        self.controls = controls
        self.close = close
        if case .review(let choice) = entry { _reviewed = State(initialValue: choice) }
    }

    private var title: String {
        switch entry {
        case .off(let row): "Turn Off Sync for “\(deviceDisplayText(row.name))”?"
        case .switchPlace(let row, let place):
            controls.waitsForBackup(place, from: row)
                ? "Sync “\(deviceDisplayText(row.name))” through Apassy Connect?"
                : "Change the sync place of “\(deviceDisplayText(row.name))”?"
        case .review(let choice):
            switch choice.kind {
            case "damaged": "Replace the damaged copy?"
            case "move": "Undo the move?"
            default: "Review the sync copy"
            }
        case .passphrase: "Enter the new sync passphrase"
        }
    }

    private var progress: String {
        if controls.cancelling { return "Cancelling…" }
        if let text = controls.flow?.text { return deviceDisplayText(text) }
        if case .switchPlace(let row, let place) = entry, controls.waitsForBackup(place, from: row) {
            return "Sending the vault and waiting for its backup…"
        }
        return "Wait for sync…"
    }

    private var review: SyncModel.Review? {
        reviewed.map { controls.review(of: $0) }
    }

    var body: some View {
        DeviceFlowSheet(title: title, icon: "refresh-cw") {
            content
            // A changed copy has its own sentence in the review content.
            if let failure = controls.failure, failure.code != "changed" {
                DeviceFeedback(text: deviceDisplayText(failure.message))
            }
            if controls.busy, controls.owner.ownerCheck == nil {
                ProgressView(progress).controlSize(.small)
            }
        } tray: {
            if let check = controls.owner.ownerCheck {
                DeviceFlowOwnerCheck(check: check, owner: controls.owner)
            } else {
                HStack(spacing: DS.s2) {
                    Button(!controls.busy && entry.id == "review" ? "Not Now" : "Cancel", role: .cancel) {
                        if controls.busy {
                            Task { await controls.cancel() }
                        } else {
                            close()
                        }
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(controls.cancelling)
                    if !controls.busy { confirmation.buttonStyle(R9PrimaryButtonStyle()) }
                }
            }
        }
        .task {
            // "Turn Off Sync" from any state opens this sheet; the sheet asks the core first.
            if case .off = entry, !controls.busy, controls.offCheck == nil, controls.failure == nil {
                await controls.checkTurnOff()
            }
        }
        .onChange(of: controls.busy) { _, busy in
            if !busy, controls.failure?.code == "cancelled" || (submitted && controls.failure == nil) { close() }
        }
        .onChange(of: controls.choice == nil) { _, gone in
            // The copy was resolved elsewhere or is no longer offered: nothing is left to review.
            if gone, reviewed != nil, !controls.busy, !submitted { close() }
        }
    }

    @ViewBuilder private var content: some View {
        switch entry {
        case .off(let row):
            Text("The vault stays on this Mac. Other devices keep their vaults.")
            if row.kind == .folder {
                Text("The copy in \(deviceDisplayText(row.place ?? "the sync folder")) stays. Delete it in Finder if you do not need it.")
            }
            if controls.offCheck?.waitingChange == true {
                Text("The latest changes are only on this Mac.").foregroundStyle(Color.warningText)
            }
            if controls.canDeleteCopy {
                Toggle(row.kind == .connect ? "Also delete the copy and its backups at Apassy Connect" : "Also delete the copy on the server",
                       isOn: $deleteCopy)
                    .disabled(controls.busy)
            }
        case .switchPlace(let row, let place):
            if controls.waitsForBackup(place, from: row) {
                Text("The place changes only after Apassy Connect confirms a backup. Change your other Macs too.")
            } else {
                Text("The vault stays on this Mac. Other devices keep their vaults.")
            }
            if row.kind == .folder {
                Text("The copy in \(deviceDisplayText(row.place ?? "the sync folder")) stays. Delete it in Finder if you do not need it.")
            }
        case .review:
            if let reviewed { reviewContent(reviewed) }
        case .passphrase:
            EmptyView()
        }
    }

    @ViewBuilder private func reviewContent(_ choice: SyncChoice) -> some View {
        Text(reviewSentence(choice))
        if let at = choice.at { Text(syncDate(at)).font(.callout).foregroundStyle(R9.mut) }
        if case .changed = review {
            Text("The copy changed. Review it again.").foregroundStyle(Color.warningText)
        } else if controls.failure?.code == "changed" {
            Text("The copy changed. Review it again.").foregroundStyle(Color.warningText)
        } else if choice.kind == "move" {
            Text("Apassy will use the earlier sync place again.")
        } else {
            ForEach(choice.options.filter { $0 == "merge" || $0 == "replace" }, id: \.self) { option in
                VStack(alignment: .leading, spacing: DS.s1) {
                    Button(option == "merge" ? "Merge the Copy into This Vault"
                           : (choice.kind == "damaged" ? "Replace with This Mac’s Vault" : "Keep This Mac’s Vault"),
                           role: option == "replace" ? .destructive : nil) {
                        resolve(option, choice: choice)
                    }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .disabled(controls.busy)
                    Text(option == "merge"
                         ? "Adds its changes. Conflicting versions are kept as copies."
                         : "Replaces the copy. Changes that exist only in the copy are lost.")
                        .font(.callout).foregroundStyle(R9.mut)
                }
            }
        }
    }

    private var currentPlace: String? {
        guard let options = controls.options,
              let place = options.places.first(where: { $0.id == options.current }) else { return nil }
        return place.kind == "relay" ? "your server" : deviceDisplayText(place.name)
    }

    private func reviewSentence(_ choice: SyncChoice) -> String {
        switch choice.kind {
        case "departed":
            if let device = choice.device {
                "“\(deviceDisplayText(device))” was removed. It left changes that this Mac has not taken."
            } else {
                "A removed device left changes that this Mac has not taken."
            }
        case "refused": "The copy at Apassy Connect is older than, or different from, what this Mac knows."
        case "damaged":
            if let place = currentPlace { "The copy in \(place) cannot be read." } else { "The copy cannot be read." }
        case "move": "The move to Apassy Connect did not finish."
        default: "The sync copy needs a decision."
        }
    }

    @ViewBuilder private var confirmation: some View {
        switch entry {
        case .off:
            if controls.offCheck != nil {
                Button("Turn Off Sync", role: deleteCopy ? .destructive : nil) {
                    submitted = true
                    Task { await controls.turnOff(delete: deleteCopy) }
                }
            } else if controls.failure != nil {
                Button("Try Again") { Task { await controls.checkTurnOff() } }
            }
        case .switchPlace(_, let place):
            Button("Change Sync Place") {
                submitted = true
                Task { await controls.turnOn(place) }
            }
        case .review:
            if case .changed(let live) = review {
                Button("Review Again") {
                    controls.clearFailure()
                    submitted = false
                    reviewed = live
                }
            } else if let reviewed, reviewed.kind == "move", reviewed.options.contains("undo") {
                Button("Undo the Move", role: .destructive) { resolve("undo", choice: reviewed) }
            }
        default:
            EmptyView()
        }
    }

    private func resolve(_ option: String, choice: SyncChoice) {
        submitted = true
        Task { await controls.resolve(option, choice: choice) }
    }
}

func syncDate(_ at: UInt64) -> String {
    Date(timeIntervalSince1970: Double(at)).formatted(date: .abbreviated, time: .shortened)
}
