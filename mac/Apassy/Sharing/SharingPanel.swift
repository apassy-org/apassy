import ApassyMacKit
import SwiftUI

/// The dialog of sharing and moving: a title, one scrolling surface, and the decision at the end.
struct SharingPanel<Content: View, Footer: View>: View {
    static var width: CGFloat { 500 }

    let title: String
    var height: CGFloat = 560
    var canClose = true
    /// Nil: no way back. Else the panel shows a Back button before the title.
    var back: (() -> Void)?
    let close: () -> Void
    @ViewBuilder let content: Content
    @ViewBuilder let footer: Footer

    @Environment(\.mainWindowContentHeight) private var windowHeight

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s2) {
                if let back {
                    Button(action: back) {
                        Image(systemName: "chevron.left")
                            .frame(width: DS.iconButton, height: DS.iconButton)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .help("Back")
                    .accessibilityLabel("Back")
                    .disabled(!canClose)
                }
                Text(title)
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(R9.fg)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: DS.s2)
                IconButton(icon: "x", label: "Close", action: close).disabled(!canClose)
            }
            .padding(.horizontal, R9.inset)
            .frame(minHeight: R9.headerHeight)
            SharingLine()
            ScrollView {
                VStack(alignment: .leading, spacing: 0) { content }
                    .padding(.horizontal, R9.inset)
                    .padding(.bottom, DS.s4)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            SharingLine()
            footer
                .padding(.horizontal, R9.inset)
                .padding(.vertical, DS.s2)
                .frame(maxWidth: .infinity, minHeight: DS.tray)
        }
        .frame(width: Self.width, height: min(height, windowHeight))
        .background(R9.panel)
    }
}

struct SharingLine: View {
    var body: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }
}

/// A sentence under a group of rows.
struct SharingNote: View {
    enum Kind { case plain, warning, error }

    let text: String
    var kind = Kind.plain

    init(_ text: String, kind: Kind = .plain) {
        self.text = text
        self.kind = kind
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
            if kind != .plain {
                Image(systemName: "exclamationmark.triangle").accessibilityHidden(true)
            }
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.system(size: 13))
        .foregroundStyle(color)
        .padding(.vertical, DS.s2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var color: Color {
        switch kind {
        case .plain: R9.mut
        case .warning: R9.warn
        case .error: R9.bad
        }
    }
}

struct PersonAvatar: View {
    let person: AccessPerson

    var body: some View {
        Circle()
            .fill(R9.selection)
            .frame(width: 32, height: 32)
            .overlay {
                if person.initials.isEmpty {
                    Icon(name: "user-round")
                } else {
                    Text(person.initials).font(.system(size: 12, weight: .semibold))
                }
            }
            .foregroundStyle(R9.link)
            .accessibilityHidden(true)
    }
}

/// A person, the source of the access under the name, and the role or the effect at the end.
struct PersonAccessRow<Trailing: View>: View {
    let person: AccessPerson
    let detail: String
    @ViewBuilder let trailing: Trailing

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s3) {
                PersonAvatar(person: person)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(verbatim: person.name).font(.system(size: 14, weight: .medium)).foregroundStyle(R9.fg)
                    if !detail.isEmpty {
                        Text(verbatim: detail).font(.system(size: 13)).foregroundStyle(R9.mut)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: DS.s2)
                trailing
            }
            .padding(.vertical, DS.s1_5)
            .frame(minHeight: R9.rowHeight)
            SharingLine()
        }
    }
}

/// The named difference in access, before the owner confirms.
struct AccessChangeList: View {
    let changes: [AccessChange]

    var body: some View {
        ForEach(changes) { change in
            PersonAccessRow(person: change.person, detail: change.detail) {
                HStack(spacing: DS.s1) {
                    Image(systemName: symbol(change.effect)).accessibilityHidden(true)
                    Text(change.effect.title)
                }
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(color(change.effect))
            }
            .accessibilityElement(children: .combine)
        }
    }

    private func symbol(_ effect: AccessChange.Effect) -> String {
        switch effect {
        case .loses: "minus.circle"
        case .gains: "plus.circle"
        case .changes: "arrow.left.arrow.right.circle"
        case .keeps: "checkmark.circle"
        }
    }

    private func color(_ effect: AccessChange.Effect) -> Color {
        switch effect {
        case .loses: R9.bad
        case .gains, .changes: R9.warn
        case .keeps: R9.mut
        }
    }
}

/// The owner check in the place of the buttons.
struct SharingOwnerCheck: View {
    let check: OwnerCheck
    let model: SharingModel
    /// The verb of the button of the passphrase field.
    let action: String
    let title: String

    var body: some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: title, simulated: false)
                OwnerCheckStrip(check: check, model: model, title: title)
            }
        case .passphrase:
            PassphraseRow(action: action, check: check, model: model)
        case .unknown:
            HStack {
                Spacer()
                Button("Cancel") { Task { await model.cancel(checkID: check.checkID) } }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        }
    }
}

extension VaultPerson {
    var accessPerson: AccessPerson { AccessPerson(id: accountID, name: displayName) }

    var roleTitle: String { role == .owner ? "Owner" : "Can edit" }

    /// The source of the access, the verified name behind the name at Connect, and the state.
    func detail(source: String) -> String {
        if you { return "You" }
        let verified = !hint.isEmpty && !name.isEmpty && name != hint ? "Verified as “\(name)”" : nil
        return [source, verified, stateNote].compactMap(\.self).joined(separator: " · ")
    }
}
