import SwiftUI

extension View {
    /// The owner check of every guarded action, over the main window. A check of the
    /// floating question window shows there instead (`OwnerCheckState.question`).
    func ownerCheckSheet() -> some View {
        modifier(OwnerCheckPresenter())
    }
}

private struct OwnerCheckPresenter: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        content.sheet(isPresented: Binding(
            get: { model.state?.ownerCheck.map { !$0.question } ?? false },
            set: { shown in if !shown { Task { await model.runState("owner_check_cancel") } } }
        )) {
            if let check = model.state?.ownerCheck {
                OwnerCheckView(check: check)
            }
        }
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
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 30))
                    .foregroundStyle(.tint)
                    .symbolRenderingMode(.hierarchical)
                Text("Confirm That It’s You")
                    .font(.title3.weight(.semibold))
            }
            Text(check.action)
                .fixedSize(horizontal: false, vertical: true)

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
                SecureField("Passphrase", text: $passphrase)
                    .textFieldStyle(.roundedBorder)
                    .focused($focused)
                    .disabled(running || !check.ready)
                    .onSubmit(submitPassphrase)
                if let note = check.touchIdNote, !check.touchId {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
                if let message = check.message {
                    Text(message).font(.callout).foregroundStyle(.red)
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
