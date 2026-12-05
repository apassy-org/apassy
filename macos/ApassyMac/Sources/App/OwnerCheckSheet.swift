import SwiftUI

extension View {
    /// The owner check of every guarded action, as a sheet over ONE window: the window
    /// that was in front when the check opened, else the window or sheet that opened
    /// last. Each sheet of the main window hosts it too (`window` names the place), so a
    /// check shows over any sheet, never behind it. A check of the floating question
    /// window shows there instead (`OwnerCheckState.question`).
    func ownerCheckSheet(window: String) -> some View {
        modifier(OwnerCheckPresenter(window: window))
    }
}

private struct OwnerCheckPresenter: ViewModifier {
    @Environment(AppModel.self) private var model
    @Environment(\.controlActiveState) private var activeState
    let window: String
    /// This host among all: two sheets of the same kind can be open at once.
    @State private var id = UUID().uuidString

    private var check: OwnerCheckState? { model.windowOwnerCheck }

    func body(content: Content) -> some View {
        content
            .onAppear { model.ownerCheckHosts.append(id) }
            .onDisappear { model.ownerCheckHostGone(id) }
            .onChange(of: check != nil, initial: true) { _, open in
                if open { claim() } else { model.ownerCheckWindow = nil }
            }
            .onChange(of: model.ownerCheckWindow) { _, owner in
                if owner == nil, check != nil { claim() }
            }
            .sheet(isPresented: Binding(
                get: { check != nil && model.ownerCheckWindow == id },
                // Escape dismisses the sheet through this binding, before the Cancel
                // button sees it: it cancels the check. A sheet that closes with its host
                // cancels nothing: the check moves to the next host (`onDisappear`).
                set: { shown in
                    guard !shown, check != nil, model.ownerCheckWindow == id else { return }
                    Task { await model.runState("owner_check_cancel") }
                }
            )) {
                if let check {
                    OwnerCheckView(check: check).scrollContentBackground(.hidden)
                }
            }
    }

    /// The key window shows the check at once; else, a moment later, the host that
    /// opened last if no other took it (`AppModel.claimOwnerCheck`).
    private func claim() {
        guard !model.claimOwnerCheck(id, key: activeState == .key) else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(150))
            model.claimUnclaimedOwnerCheck(id)
        }
    }
}

extension AppModel {
    /// The owner check of the main window and its sheets. The floating question window
    /// shows its own (`OwnerCheckState.question`).
    var windowOwnerCheck: OwnerCheckState? {
        state?.ownerCheck.flatMap { $0.question ? nil : $0 }
    }

    /// Host `id` claims the open check: the key window shows it at once. False: it is
    /// not in front, and waits (`claimUnclaimedOwnerCheck`).
    func claimOwnerCheck(_ id: String, key: Bool) -> Bool {
        guard key else { return false }
        // A window and its sheet can both read as key: the one opened later is on top.
        if let owner = ownerCheckWindow, let mine = ownerCheckHosts.firstIndex(of: id),
           let theirs = ownerCheckHosts.firstIndex(of: owner), theirs > mine {
            return true
        }
        ownerCheckWindow = id
        return true
    }

    /// With none of Apassy in front (a check from the command line or the browser), the
    /// host that opened last shows it: the topmost sheet, else the window.
    func claimUnclaimedOwnerCheck(_ id: String) {
        if ownerCheckWindow == nil, windowOwnerCheck != nil, ownerCheckHosts.last == id {
            ownerCheckWindow = id
        }
    }

    /// A host closed. A sheet that closes hands an open check to the host below it.
    func ownerCheckHostGone(_ id: String) {
        ownerCheckHosts.removeAll { $0 == id }
        if ownerCheckWindow == id { ownerCheckWindow = nil }
    }
}

/// "Confirm that it is you": Touch ID, or the passphrase.
struct OwnerCheckView: View {
    @Environment(AppModel.self) private var model
    let check: OwnerCheckState

    @State private var passphrase = ""
    @FocusState private var focused: Bool

    private var running: Bool { check.running != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                // Touch ID first when the Mac has it: it starts at once (`onAppear`).
                Image(systemName: check.touchId ? "touchid" : "lock.shield.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.tint)
                    .symbolRenderingMode(.hierarchical)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Confirm That It’s You")
                        .font(.title3.weight(.semibold))
                    Text(check.action)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if !check.variables.isEmpty {
                Grid(alignment: .leading, verticalSpacing: 4) {
                    ForEach(check.variables, id: \.self) { binding in
                        GridRow {
                            Text(binding.variable).font(.body.monospaced())
                            Text(binding.item).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if let accounts = check.accounts {
                Picker("Account", selection: Binding(
                    get: { accounts.chosen ?? -1 },
                    set: { index in Task { await model.runState("owner_check_choose_account", ["index": .number(Double(index))]) } }
                )) {
                    ForEach(Array(accounts.rows.enumerated()), id: \.offset) { index, row in
                        VStack(alignment: .leading) {
                            Text(row.who.isEmpty ? row.item : row.who)
                            Text([row.item, row.added].filter { !$0.isEmpty }.joined(separator: " · "))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        .tag(index)
                    }
                }
                .pickerStyle(.radioGroup)
            }
            ForEach(check.notes + [check.remoteControl].compactMap { $0 }, id: \.self) { note in
                Label(note, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .font(.callout)
            }

            VStack(alignment: .leading, spacing: 6) {
                SecureField("Passphrase", text: $passphrase,
                            prompt: Text(check.touchId ? "Or type your passphrase" : "Passphrase"))
                    .textFieldStyle(.roundedBorder)
                    .focused($focused)
                    .disabled(running || !check.ready)
                    .onSubmit(submitPassphrase)
                    .accessibilityIdentifier("ownerCheck.passphrase")
                if let note = check.touchIdNote, !check.touchId {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
                if let message = check.message {
                    Text(message).font(.callout).foregroundStyle(.red)
                        .accessibilityIdentifier("ownerCheck.message")
                }
                if let running = check.running {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text(running == "touch_id" ? "Waiting for Touch ID…" : "Checking…")
                            .foregroundStyle(.secondary)
                    }
                    .font(.callout)
                }
            }

            HStack {
                if check.touchId {
                    Button {
                        Task { await model.runState("owner_check_touch_id") }
                    } label: {
                        Label("Use Touch ID", systemImage: "touchid")
                    }
                    .disabled(running || !check.ready)
                }
                Spacer()
                Button("Cancel", role: .cancel) {
                    Task { await model.runState("owner_check_cancel") }
                }
                .keyboardShortcut(.cancelAction)
                Button("Confirm", action: submitPassphrase)
                    .keyboardShortcut(.defaultAction)
                    .disabled(passphrase.isEmpty || running || !check.ready)
            }
        }
        .padding(20)
        .frame(width: 440)
        // The field is off while the backend checks (Touch ID, a passphrase): it loses the
        // focus then, and takes it back for the next try.
        .onChange(of: running || !check.ready) { _, busy in
            if !busy { focused = true }
        }
        .onAppear {
            focused = true
            // Touch ID starts at once when it is available, as in the egui window.
            if check.touchId, check.ready, check.running == nil {
                Task { await model.runState("owner_check_touch_id") }
            }
        }
    }

    private func submitPassphrase() {
        guard !passphrase.isEmpty, !running, check.ready else { return }
        let typed = passphrase
        passphrase = ""
        Task { await model.runState("owner_check_passphrase", ["passphrase": .string(typed)]) }
    }
}
