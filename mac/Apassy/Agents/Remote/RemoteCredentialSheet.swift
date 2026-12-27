import ApassyMacKit
import SwiftUI

struct RemoteCredentialPresenter: ViewModifier {
    let model: RemoteModel?
    let fromSetup: Bool

    func body(content: Content) -> some View {
        content.sheet(item: Binding(
            get: { model?.choice?.fromSetup == fromSetup ? model?.choice : nil },
            set: { choice in
                if choice == nil, model?.choice?.fromSetup == fromSetup { model?.closeCredentials() }
            }
        )) { choice in
            if let model { RemoteCredentialSheet(model: model, choice: choice) }
        }
    }
}

private struct RemoteCredentialSheet: View {
    let model: RemoteModel
    @Bindable var choice: RemoteCredentialChoice

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: DS.s3) {
                HStack(spacing: DS.s3) {
                    Tile(icon: "key-round", size: DS.lead).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text("Choose Credentials").font(.headline).accessibilityAddTraits(.isHeader)
                        Text(choice.agent.name).font(.callout).foregroundStyle(R9.mut)
                            .lineLimit(model.changing ? nil : 1)
                            .help(choice.agent.name)
                    }
                    Spacer()
                    if choice.hasList {
                        Text("\(choice.wanted.count) selected").foregroundStyle(R9.mut)
                            .help("Each remote run still needs your approval.")
                    }
                }
                if choice.hasList && !choice.empty && !model.changing {
                    TextField("Search credentials", text: $choice.search)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("Search credentials")
                }
                if let message = choice.message {
                    Text(message).font(.callout).foregroundStyle(R9.bad)
                }
                Group {
                    if model.changing && choice.changed {
                        ScrollView {
                            VStack(alignment: .leading, spacing: DS.s3) {
                                changes("Add", choice.additions)
                                changes("Remove", choice.removals)
                            }
                        }
                    } else {
                        items.disabled(model.changing)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .padding(DS.s5)
            Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
            footer.padding(.horizontal, DS.s5)
                .frame(maxWidth: .infinity, minHeight: DS.tray)
        }
        .frame(width: DS.sheet, height: 500)
        .interactiveDismissDisabled(model.changing)
        .task { await model.loadCredentials(choice) }
        .onDisappear {
            if model.choice === choice { model.closeCredentials() }
        }
    }

    @ViewBuilder private var items: some View {
        if choice.loading {
            ProgressView("Loading credentials…")
        } else if choice.empty {
            Text("No credentials in this vault.").foregroundStyle(R9.mut)
        } else if choice.hasList {
            let matches = choice.matches
            if matches.isEmpty {
                Text("No matching credentials.").foregroundStyle(R9.mut)
            } else {
                R9Card {
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(matches) { item in
                                if item.id != matches.first?.id { Divider() }
                                row(item)
                            }
                        }
                    }
                }
            }
        } else {
            Spacer()
        }
    }

    @ViewBuilder private func changes(_ title: String, _ items: [RemoteCredential]) -> some View {
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: DS.s1) {
                R9SectionHeader("\(title) · \(items.count)")
                R9Card {
                    ForEach(items) { item in
                        if item.id != items.first?.id { Divider() }
                        name(item).modifier(RemoteRow())
                    }
                }
            }
        }
    }

    private func name(_ item: RemoteCredential) -> some View {
        HStack(spacing: DS.s2) {
            Icon(name: item.kind.icon).foregroundStyle(R9.mut).accessibilityHidden(true)
            Text(item.name).lineLimit(model.changing ? nil : 1).foregroundStyle(R9.fg)
            if choice.needsItemID(item) {
                Text("Item ID \(String(item.id))").font(.callout).foregroundStyle(R9.mut).fixedSize()
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(label(item))
    }

    private func label(_ item: RemoteCredential) -> String {
        let suffix = choice.needsItemID(item) ? ", Item ID \(item.id)" : ""
        return "\(item.name), \(item.kind.title)\(suffix)"
    }

    private func row(_ item: RemoteCredential) -> some View {
        let detail = item.fixed ? (item.chosen ? "Access set by another rule" : "Not for this agent") : item.kind.title
        return Toggle(isOn: Binding(
            get: { choice.wanted.contains(item.id) },
            set: { value in if choice.wanted.contains(item.id) != value { choice.toggle(item) } }
        )) {
            name(item)
        }
        .toggleStyle(.checkbox)
        .disabled(item.fixed)
        .modifier(RemoteRow())
        .help("\(item.name) · \(detail)")
        .accessibilityLabel(item.fixed ? "\(label(item)), \(detail)" : label(item))
    }

    @ViewBuilder private var footer: some View {
        if let check = model.ownerCheck {
            RemoteOwnerCheck(model: model, check: check, title: "Allow credential access", action: "Save")
        } else {
            HStack(spacing: DS.s2) {
                if model.changing {
                    ProgressView().controlSize(.small)
                    Text("Saving…")
                } else if choice.hasList && !choice.restricted {
                    Text("All credentials · Read-only").font(.callout).foregroundStyle(R9.mut)
                }
                Spacer()
                Button("Cancel") { model.closeCredentials() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(model.changing)
                PrimaryButton(title: "Save", enabled: choice.changed && !model.changing && !choice.loading) {
                    Task { await model.saveCredentials(choice) }
                }
            }
        }
    }
}
