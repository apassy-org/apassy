import ApassyMacKit
import SwiftUI

/// The side of the person who gets access: answer a code, compare the words, and join.
struct JoinVaultSheet: View {
    let model: SharingModel

    @Environment(\.dismiss) private var dismiss
    @FocusState private var codeFocused: Bool
    @State private var code = ""
    /// The unlock of the active vault when the sheet opened.
    @State private var unlockID: String?

    init(model: SharingModel) {
        self.model = model
        _unlockID = State(initialValue: model.unlockID)
    }

    private var shown: PeopleStep? {
        model.peopleStep.flatMap { $0.state == .words ? $0 : nil }
    }

    var body: some View {
        SharingPanel(
            title: "Join a shared vault", height: 460, canClose: model.peopleStep?.state != .sending,
            close: { dismiss() }
        ) {
            if let step = shown {
                PeopleStepBody(step: step)
            } else {
                offers
                R9SectionHeader("Code from another person").padding(.top, DS.s3)
                TextField("Paste the code", text: $code)
                    .textFieldStyle(.roundedBorder)
                    .focused($codeFocused)
                    .disabled(model.isWorking)
                    .onSubmit(accept)
                    .padding(.vertical, DS.s2)
                SharingNote("""
                    You need a code only the first time that you share with a person. \
                    After you both compare the words, their vaults show here.
                    """)
                if model.peopleStep?.state == .done, model.peopleStep?.action == .join {
                    SharingNote("You joined the vault. Open it from Apassy Connect with its vault passphrase.")
                }
            }
            if let error = model.peopleError { SharingNote(error, kind: .error) }
        } footer: {
            footer
        }
        .interactiveDismissDisabled(model.isPeopleWorking)
        .task {
            codeFocused = true
            await model.openPeople()
        }
        .onChange(of: model.peopleStep?.state) { _, state in
            if state == .done { code = "" }
        }
        .onDisappear { code = "" }
    }

    @ViewBuilder private var offers: some View {
        if let offers = model.people?.offers, !offers.isEmpty {
            R9SectionHeader("Shared with you").padding(.top, DS.s3)
            ForEach(offers) { offer in
                VStack(spacing: 0) {
                    HStack(spacing: DS.s3) {
                        Tile(icon: "lock")
                        VStack(alignment: .leading, spacing: DS.s0_5) {
                            Text(verbatim: offer.vaultName ?? "A vault").font(.system(size: 14, weight: .medium))
                            Text(verbatim: "Shared by \(offer.ownerName)").font(.system(size: 13)).foregroundStyle(R9.mut)
                        }
                        Spacer(minLength: DS.s2)
                        Button("Join…") {
                            let unlock = unlockID
                            Task { await model.joinVault(offer, in: unlock) }
                        }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .disabled(model.isWorking)
                            .accessibilityLabel("Join \(offer.vaultName ?? "the vault") of \(offer.ownerName)")
                    }
                    .frame(minHeight: R9.rowHeight)
                    SharingLine()
                }
            }
        }
    }

    @ViewBuilder private var footer: some View {
        if let check = model.ownerCheck {
            SharingOwnerCheck(check: check, model: model, action: "Confirm", title: "Touch ID to confirm")
        } else if let step = shown {
            PeopleStepFooter(step: step, model: model)
        } else {
            HStack(spacing: DS.s2) {
                if model.isPeopleWorking {
                    ProgressView().controlSize(.small)
                    Text("Contacting Connect…").font(.callout).foregroundStyle(R9.mut)
                }
                Spacer()
                Button(model.isPeopleWorking ? "Cancel" : "Done") {
                    if model.isPeopleWorking { Task { await model.cancel(checkID: nil) } } else { dismiss() }
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .keyboardShortcut(.cancelAction)
                .disabled(model.peopleStep?.state == .sending)
                Button("Continue", action: accept)
                    .buttonStyle(R9PrimaryButtonStyle())
                    .disabled(model.isWorking || code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
    }

    private func accept() {
        guard !model.isWorking else { return }
        let value = code
        let unlock = unlockID
        Task { await model.acceptShareCode(value, in: unlock) }
    }
}

#if DEBUG
#Preview("Join a shared vault") {
    SharingPreview { _, model in JoinVaultSheet(model: model) }
}
#endif
