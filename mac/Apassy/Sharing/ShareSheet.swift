import ApassyMacKit
import SwiftUI

struct ShareSheet: View {
    let model: SharingModel
    let subject: SharingPresentation.Subject
    let vaultName: String

    @Environment(\.dismiss) private var dismiss
    @Environment(\.mainWindowContentHeight) private var contentHeight
    @State private var access: LinkAccess = .anyone
    @State private var addresses = ""
    @State private var expiry: LinkOptions.Expiry = .week
    @State private var oneTime = false
    @State private var copyFeedback = LinkCopyFeedback()

    private var title: String { "Share \(subject.name)" }

    private var options: LinkOptions {
        LinkOptions(
            expiry: expiry, oneTime: oneTime,
            emails: access == .emails ? addresses.split(whereSeparator: { ",;".contains($0) || $0.isWhitespace })
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty } : nil
        )
    }

    private var created: String? {
        model.attempt?.outcome == .created ? model.attempt?.link : nil
    }

    private var liveLinks: [LinkRow] {
        model.sheetLinks?.links.filter { $0.state == .live } ?? []
    }

    private var block: String? {
        guard let snapshot = model.sheetLinks else { return "Apassy is checking the account." }
        switch snapshot.account {
        case .none: return "This Mac has no Apassy Connect account. Set up an account in Settings › Connect."
        case .opening: return "Apassy is opening the Connect account."
        case .signedOut: return "Sign in again in Settings › Connect."
        case .removed: return "This Mac no longer has access to the Connect account."
        case .open: break
        }
        if snapshot.connect?.noLinks == true { return "This relay does not offer links." }
        if snapshot.connect?.atLimit == true {
            return "This account has its most live links. Revoke a link in Settings › Connect › Public Links."
        }
        if access == .emails, snapshot.connect?.mail == false {
            return "This relay cannot send e-mail codes. Choose “Anyone with the link”."
        }
        if let emails = options.emails, !(1...20).contains(emails.count) {
            return "Enter 1 to 20 e-mail addresses."
        }
        return nil
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                header
                if let created {
                    Section {
                        Label {
                            Text(copyFeedback.isVisible ? "Link copied. Clears in 2 minutes." : "Link ready")
                        } icon: {
                            Icon(name: "circle-check").foregroundStyle(Color.successText)
                        }
                        if let error = model.sheetError {
                            Text(error).foregroundStyle(Color.productionText)
                        }
                    }
                    .id(created)
                } else {
                    if !liveLinks.isEmpty {
                        Section("Links") {
                            ForEach(liveLinks) { row in
                                PublicLinkAccessRow(row: row, model: model)
                            }
                        }
                    }
                    Section {
                        Picker("Who can open it", selection: $access) {
                            Text("Anyone with the link").tag(LinkAccess.anyone)
                            Text("Only these e-mail addresses").tag(LinkAccess.emails)
                        }
                        if access == .emails {
                            TextField("E-mail addresses", text: $addresses)
                        }
                        Picker("Expires", selection: $expiry) {
                            ForEach(LinkOptions.Expiry.allCases) { expiry in Text(expiry.label).tag(expiry) }
                        }
                        Toggle("Show once", isOn: $oneTime)
                        if let error = model.sheetError ?? block {
                            Text(error).foregroundStyle(Color.productionText)
                        }
                    } header: {
                        Text("Link")
                    } footer: {
                        VStack(alignment: .leading, spacing: DS.s1) {
                            Text("Later changes do not reach it.")
                            Text(EffectSentence.make(name: subject.name, count: subject.count, options: options))
                        }
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    }
                }
            }
            .formStyle(.grouped)
            .allowsHitTesting(!model.isWorking)
            .accessibilityHidden(model.ownerCheck != nil)

            Divider()
            footer
                .padding(.horizontal, DS.s5)
                .frame(maxWidth: .infinity, minHeight: DS.tray)
                .background(model.ownerCheck == nil ? AnyShapeStyle(.background) : AnyShapeStyle(.quaternary))
        }
        .frame(width: DS.sheet, height: min(480, contentHeight))
        .interactiveDismissDisabled(model.isWorking)
        .task(id: copyFeedback.expiresAt) { await copyFeedback.clearAfterExpiry() }
        .task(id: subject.id) { await model.openSheet(target: subject.target) }
        .onExitCommand {
            if model.attempt?.state == .checking {
                Task { await model.cancel(checkID: model.ownerCheck?.checkID) }
            } else if !model.isWorking {
                dismiss()
            }
        }
    }

    private var header: some View {
        Section {
            HStack(spacing: DS.s3) {
                Tile(icon: subject.icon, size: DS.lead)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(title).font(.system(size: 17, weight: .semibold)).lineLimit(1).help(title)
                    Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(1).help(subtitle)
                }
                Spacer(minLength: 0)
            }
            .accessibilityElement(children: .combine)
        }
    }

    private var subtitle: String {
        guard let count = subject.count else { return "Credential · \(vaultName)" }
        return "Folder · \(count) \(count == 1 ? "credential" : "credentials") · \(vaultName)"
    }

    @ViewBuilder private var footer: some View {
        if let check = model.ownerCheck {
            switch check.method {
            case .touchID:
                let title = "Touch ID to share \(subject.name)"
                HStack(spacing: DS.s3) {
                    TouchIDGlyph(check: check, model: model, label: title, simulated: false)
                    OwnerCheckStrip(check: check, model: model, title: title)
                }
            case .passphrase:
                PassphraseRow(action: "Share", check: check, model: model)
            case .unknown:
                Button("Cancel") { Task { await model.cancel(checkID: check.checkID) } }
            }
        } else {
            HStack {
                if model.isWorking {
                    ProgressView().controlSize(.small)
                    Text(model.attempt?.state == .sending ? "Contacting Connect…" : "Waiting for the owner check…")
                }
                Spacer()
                if let created {
                    Button("Copy Link") {
                        Task { await copyFeedback.copy(created, model: model) }
                    }
                    PrimaryButton(title: "Done") { dismiss() }
                } else if model.attempt?.state == .checking {
                    Button("Cancel") { Task { await model.cancel(checkID: nil) } }
                        .keyboardShortcut(.cancelAction)
                } else if !model.isWorking {
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    if model.attempt?.retry == true {
                        PrimaryButton(title: "Try Again") { Task { await model.retry() } }
                    } else {
                        PrimaryButton(title: "Share", enabled: block == nil) {
                            Task { await model.createLink(target: subject.target, options: options) }
                        }
                        .help(block ?? title)
                        .fixedSize()
                    }
                }
            }
        }
    }
}

#if DEBUG
#Preview("Share · Light") {
    SharingPreview { _, model in
        ShareSheet(model: model, subject: .init(target: .folder("work"), name: "Work", icon: "folder", count: 12), vaultName: "Personal")
    }
    .preferredColorScheme(.light)
}

#Preview("Share a folder with a long name · Dark") {
    SharingPreview { _, model in
        ShareSheet(
            model: model,
            subject: .init(target: .folder("work"), name: "Billing integration and nightly settlement service", icon: "folder", count: 12),
            vaultName: "Personal"
        )
    }
    .preferredColorScheme(.dark)
}
#endif
