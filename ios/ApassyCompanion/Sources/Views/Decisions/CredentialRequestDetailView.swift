import ApassyVaultKit
import SwiftUI

/// A credential request of an agent (ADR 0049), on the layout of the access request: what is
/// asked and for whom, where to get it, one field per field of the card, and Dismiss / Save in the
/// fixed bar at the bottom. Agent text is plain text: the "Get it at" place is never a link.
struct CredentialRequestDetailView: View {
  let model: CredentialRequestsModel
  let identity: String
  @Environment(\.scenePhase) private var scenePhase
  @Environment(\.dynamicTypeSize) private var typeSize
  private var request: RelayCredentialRequest? { model.requests.first { $0.id == identity } }

  var body: some View {
    TimelineView(.periodic(from: .now, by: 1)) { time in
      if let request {
        detail(request, at: time.date)
      } else {
        ContentUnavailableView("This request is unavailable", systemImage: "clock")
      }
    }
    .navigationTitle("Credential request")
    .navigationBarTitleDisplayMode(.inline)
    // The bar takes the place of the tab bar, as on the question page.
    .toolbarVisibility(.hidden, for: .tabBar)
    .onDisappear { model.cancel(clear: false) }
    .onChange(of: scenePhase) { _, phase in
      if phase == .background { model.cancel(clear: true) }
    }
  }

  private func detail(_ r: RelayCredentialRequest, at date: Date) -> some View {
    let c = r.card
    let open = r.state == "open" && r.receipt == nil
      && date.timeIntervalSince1970 < Double(c.expires_at)
    return List {
      Section {
        DecisionHeader(
          agent: escaped(c.agent.name),
          sentence: "\(escaped(c.agent.name)) asks for \(escaped(c.name))",
          detail: c.project.isEmpty ? nil : escaped(c.project),
          deadline: open ? Date(timeIntervalSince1970: TimeInterval(c.expires_at)) : nil)
      }
      .listRowBackground(Color.clear)
      .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
      if let status = model.statusText(r, at: date) {
        Section {
          Text(verbatim: status).accessibilityIdentifier("credential.status")
        }
      }
      Section {
        Text(verbatim: "The agent says: \(escaped(c.purpose))")
        if let domain = c.where_domain {
          Text("Get it at \(Text(verbatim: escaped(domain)).fontWeight(.medium))")
        } else if !c.where_to_get.isEmpty {
          Text("Get it at \(Text(verbatim: escaped(c.where_to_get)).fontWeight(.medium))")
        }
        LabeledContent("Asked on", value: escaped(c.asker.name))
        LabeledContent("Vault", value: escaped(c.vault_name))
      }
      Section {
        ForEach(Array(c.fields.enumerated()), id: \.offset) { index, field in
          fieldRow(r, field, at: index)
        }
      }
    }
    .contentMargins(.bottom, 24, for: .scrollContent)
    .safeAreaInset(edge: .bottom) {
      if open { actions(r, at: date) }
    }
  }

  /// One field: its name, the variable name in secondary text, and a masked field with a paste
  /// button for a secret.
  private func fieldRow(_ r: RelayCredentialRequest, _ field: CredentialField, at index: Int)
    -> some View
  {
    let text = Binding(
      get: { model.value(r, at: index) },
      set: { model.setValue($0, for: r, at: index) })
    let label = escaped(field.name)
    return VStack(alignment: .leading, spacing: 4) {
      HStack(alignment: .firstTextBaseline) {
        Text(verbatim: label).font(.subheadline.weight(.medium))
        if let env = field.env_name {
          Text(verbatim: escaped(env)).font(.caption.monospaced()).foregroundStyle(.secondary)
        }
      }
      HStack {
        if field.secret {
          SecureField(label, text: text)
            // Saved in the vault for the agent: as in the item editor (`SecretInput`), not a
            // password that iOS should offer to keep in Apple Passwords.
            .textContentType(.oneTimeCode)
          PasteButton(payloadType: String.self) { strings in
            guard let pasted = strings.first else { return }
            Task { @MainActor in model.setValue(pasted, for: r, at: index) }
          }
          .labelStyle(.iconOnly)
          .buttonBorderShape(.capsule)
        } else {
          TextField(label, text: text)
            .keyboardType(field.kind == "url" ? .URL : .default)
        }
      }
      .textInputAutocapitalization(.never)
      .autocorrectionDisabled()
      .disabled(!model.actionable(r))
    }
    .accessibilityIdentifier("credential.field.\(index)")
  }

  /// The fixed bar: Dismiss and Save, 50 points high.
  private func actions(_ r: RelayCredentialRequest, at date: Date) -> some View {
    let layout =
      typeSize.isAccessibilitySize
      ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
    return DecisionBar {
      if model.busy == r.id {
        Button { model.cancel(clear: false) } label: { Text("Cancel Face ID") }
          .decisionButton(.secondary)
      }
      layout {
        Button(role: .destructive) { Task { await model.dismiss(r) } } label: {
          Text("Dismiss")
        }
        .decisionButton(.deny)
        .disabled(!model.actionable(r, at: date) && model.busy != r.id)
        .accessibilityIdentifier("credential.dismiss")
        Button { Task { await model.save(r) } } label: {
          Label("Save", systemImage: "faceid")
        }
        .decisionButton(.primary)
        .disabled(!model.canSave(r, at: date))
        .accessibilityIdentifier("credential.save")
      }
    }
  }

  /// `AccessText.escaped`: control, format, and separator characters shown, not obeyed.
  private func escaped(_ text: String) -> String { AccessText.escaped(text) }
}
