import ApassyMacKit
import SwiftUI

struct DeviceFlowSheet<Content: View, Tray: View>: View {
    let title: String
    let icon: String
    @ViewBuilder let content: Content
    @ViewBuilder let tray: Tray

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s3) {
                Tile(icon: icon, size: DS.lead)
                Text(title).font(.headline).accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
            }
            .padding(DS.s5)

            ViewThatFits(in: .vertical) {
                bodyContent.fixedSize(horizontal: false, vertical: true)
                ScrollView { bodyContent }
            }
            .frame(maxHeight: 290)

            tray
                .padding(.horizontal, DS.s5)
                .padding(.vertical, DS.s2)
                .frame(maxWidth: .infinity, minHeight: DS.tray, alignment: .trailing)
                .background(.quaternary.opacity(0.6))
        }
        .frame(width: DS.sheet)
    }

    private var bodyContent: some View {
        VStack(alignment: .leading, spacing: DS.s3) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, DS.s5)
            .padding(.bottom, DS.s5)
    }
}

struct DeviceFlowOwnerCheck: View {
    let check: OwnerCheck
    let owner: any OwnerCheckHandling
    var allowsPassphrase = true

    var body: some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: owner, label: deviceDisplayText(check.title), simulated: simulated)
                if allowsPassphrase {
                    OwnerCheckStrip(check: check, model: owner, title: deviceDisplayText(check.title))
                } else {
                    Text(deviceDisplayText(check.title)).font(.callout)
                    Spacer()
                    Button("Cancel", role: .cancel) { Task { await owner.cancel(checkID: check.checkID) } }
                        .keyboardShortcut(.cancelAction)
                }
            }
        case .passphrase where allowsPassphrase && check.allowPassphrase:
            PassphraseRow(action: "Confirm", check: check, model: owner).id(check.checkID)
        default:
            Button("Cancel", role: .cancel) { Task { await owner.cancel(checkID: check.checkID) } }
                .keyboardShortcut(.cancelAction)
        }
    }

    private var simulated: Bool {
        #if DEBUG
        UserDefaults.standard.bool(forKey: "ApassyFakeCore")
        #else
        false
        #endif
    }
}
