import ApassyMacKit
import SwiftUI

/// The frame of a device or sync action: its name, what it does, and the row for the decision.
///
/// Buttons in the tray have the secondary style. Give the main action `DevicePrimaryButton`, or
/// `R9PrimaryButtonStyle` when Return must not start it.
struct DeviceFlowSheet<Content: View, Tray: View>: View {
    let title: String
    let icon: String
    @ViewBuilder let content: Content
    @ViewBuilder let tray: Tray

    var body: some View {
        VStack(spacing: 0) {
            DeviceFlowHeader(title: title, icon: icon)

            ViewThatFits(in: .vertical) {
                bodyContent.fixedSize(horizontal: false, vertical: true)
                ScrollView { bodyContent }
            }
            .frame(maxHeight: 320)

            DeviceFlowTray { tray }
        }
        .frame(width: DS.sheet)
        .presentationBackground(R9.panel)
    }

    private var bodyContent: some View {
        VStack(alignment: .leading, spacing: DS.s3) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .foregroundStyle(R9.fg)
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s4)
    }
}

struct DeviceFlowHeader: View {
    let title: String
    let icon: String
    var subtitle: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: DS.s3) {
                Tile(icon: icon, size: 28, tint: R9.mut).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(R9.fg)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    if let subtitle { Text(subtitle).font(.system(size: 13)).foregroundStyle(R9.mut) }
                }
                Spacer(minLength: 0)
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s3)
            .frame(minHeight: R9.headerHeight)
            Divider().overlay(R9.stroke)
        }
    }
}

struct DeviceFlowTray<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) {
            Divider().overlay(R9.stroke)
            content
                .buttonStyle(R9SecondaryButtonStyle())
                .foregroundStyle(R9.fg)
                .padding(.horizontal, R9.inset)
                .padding(.vertical, DS.s2)
                .frame(maxWidth: .infinity, minHeight: DS.tray, alignment: .trailing)
        }
    }
}

/// The main action of a sheet. Return starts it while it is enabled.
struct DevicePrimaryButton: View {
    let title: String
    var enabled = true
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .buttonStyle(R9PrimaryButtonStyle())
            .keyboardShortcut(enabled ? .defaultAction : nil)
            .disabled(!enabled)
    }
}

/// One of the six safety words that the owner compares on two devices.
struct DeviceSafetyWord: View {
    let word: String

    var body: some View {
        Text(word)
            .font(.system(size: 13, weight: .medium, design: .monospaced))
            .foregroundStyle(R9.fg)
            .padding(.horizontal, DS.s2)
            .frame(minWidth: 96, minHeight: DS.iconButton)
            .background(R9.raised, in: RoundedRectangle(cornerRadius: DS.rLg, style: .continuous))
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
                    DeviceFlowCheckStrip(check: check, owner: owner)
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

/// `OwnerCheckStrip` with a title that wraps: device and sync checks name a vault or a device,
/// and a sheet is too narrow for one line.
private struct DeviceFlowCheckStrip: View {
    let check: OwnerCheck
    let owner: any OwnerCheckHandling

    var body: some View {
        HStack(spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(check.error == .touchIDFailed ? "Touch ID didn’t match" : deviceDisplayText(check.title))
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: DS.s1) {
                    if let message = check.error?.message {
                        Text(message).foregroundStyle(Color.productionText)
                    }
                    if check.allowPassphrase {
                        Button("Use Passphrase") { Task { await owner.usePassphrase(checkID: check.checkID) } }
                            .buttonStyle(.link)
                    }
                }
                .font(.callout)
            }
            Spacer(minLength: DS.s2)
            Button("Cancel") { Task { await owner.cancel(checkID: check.checkID) } }.fixedSize()
        }
    }
}
