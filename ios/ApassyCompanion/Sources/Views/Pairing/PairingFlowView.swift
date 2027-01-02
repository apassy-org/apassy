import ApassyCompanionKit
import SwiftUI

/// The pairing flow. It shows one screen for each step of `PairingModel`.
struct PairingFlowView: View {
    let model: PairingModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            switch model.step {
            case .welcome:
                WelcomeView(model: model)
            case .scan:
                ScanView(model: model)
            case .connecting(let macName):
                ConnectingView(model: model, macName: macName)
            case .code(let macName, let code, let expiresAt):
                CodeView(model: model, macName: macName, code: code, expiresAt: expiresAt)
            case .paired(let macName):
                PairedView(model: model, macName: macName)
            case .denied:
                PairingResultView(
                    symbol: "xmark.circle.fill", tint: R9.bad, title: "Pairing was closed",
                    message:
                        "Apassy on your Mac closed the pairing: it was cancelled, or the code was typed wrong three times. Nothing is paired.",
                    model: model)
            case .expired:
                PairingResultView(
                    symbol: "clock.badge.exclamationmark.fill", tint: R9.warn, title: "The code has expired",
                    message:
                        "The pairing window of your Mac ended. Nothing is paired. \(ApassyCode.macPlace)",
                    model: model)
            case .failed(let title, let message):
                PairingResultView(
                    symbol: "exclamationmark.triangle.fill", tint: R9.warn, title: title, message: message,
                    model: model)
            }
        }
        .animation(reduceMotion ? nil : .snappy, value: model.step)
        #if targetEnvironment(simulator)
            .task { model.startFromLaunchArgument() }
        #endif
    }
}

/// The frame of a pairing screen: content that scrolls, and actions pinned below it.
///
/// The actions have an opaque background and a separator, so no content shows through them. With
/// very large text, or on an iPhone on its side, pinned actions would leave no room for the
/// content: they scroll at its end. So they do on a screen with a field (`scrollsActions`), where the
/// keyboard takes the lower half.
struct PairingScreen<Content: View, Actions: View>: View {
    var scrollsActions = false
    @ViewBuilder let content: Content
    @ViewBuilder let actions: Actions

    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.verticalSizeClass) private var verticalSizeClass

    private var pinsActions: Bool { !scrollsActions && !typeSize.isAccessibilitySize && verticalSizeClass != .compact }

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                content
                    .frame(maxWidth: .infinity)
                if !pinsActions {
                    actionStack(pinned: false)
                }
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 32)
        }
        .scrollBounceBehavior(.basedOnSize)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if pinsActions {
                actionStack(pinned: true)
            }
        }
        .r9SurfaceBackground()
    }

    /// Nothing at all for a step without actions: no empty bar and no lone separator.
    private func actionStack(pinned: Bool) -> some View {
        Group(subviews: actions) { buttons in
            if !buttons.isEmpty {
                VStack(spacing: 12) {
                    if pinned {
                        Rectangle().fill(R9.stroke).frame(height: 1)
                    }
                    // Some flows still have glass buttons.
                    GlassEffectContainer(spacing: 12) {
                        VStack(spacing: 12) { buttons }
                            .frame(maxWidth: .infinity)
                    }
                }
                .padding(.horizontal, pinned ? 24 : 0)
                .padding(.bottom, pinned ? 8 : 0)
                // The color goes on below the home indicator.
                .r9SurfaceBackground()
            }
        }
        .controlSize(.large)
    }
}

/// A big symbol, a title, and a message. The screens of the pairing flow start with it.
struct PairingHero: View {
    let symbol: String
    var tint: Color = R9.link
    let title: String
    var message: String?

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: symbol)
                .font(.system(size: 56))
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            Text(title)
                .font(.title.bold())
                .foregroundStyle(R9.fg)
                .multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
            if let message {
                Text(message)
                    .font(.body)
                    .foregroundStyle(R9.mut)
                    .multilineTextAlignment(.center)
            }
        }
    }
}

/// The end of a pairing that did not work, with a way to start again.
struct PairingResultView: View {
    let symbol: String
    let tint: Color
    let title: String
    let message: String
    let model: PairingModel

    var body: some View {
        PairingScreen {
            PairingHero(symbol: symbol, tint: tint, title: title, message: message)
        } actions: {
            Button {
                model.startAgain()
            } label: {
                Text("Scan a new code")
            }
            .buttonStyle(R9PrimaryButtonStyle())
            Button {
                model.backToWelcome()
            } label: {
                Text("Back")
            }
            .buttonStyle(R9SecondaryButtonStyle())
        }
    }
}

/// One sentence above the button that leaves the setup, when that locks a vault (`RootModel.lockNotice`).
struct LockNotice: View {
    @Environment(RootModel.self) private var root: RootModel?

    var body: some View {
        if let notice = root?.lockNotice {
            Label(notice, systemImage: "lock")
                .font(.footnote)
                .foregroundStyle(R9.mut)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("setup.lockNotice")
        }
    }
}

/// A note in a tinted box: a notice, or the warning of the Simulator.
struct CalloutView: View {
    let symbol: String
    var tint: Color = R9.warn
    let text: String

    var body: some View {
        Label {
            Text(text)
                .font(.callout)
                .foregroundStyle(R9.fg)
                .frame(maxWidth: .infinity, alignment: .leading)
        } icon: {
            Image(systemName: symbol)
                .foregroundStyle(tint)
        }
        .padding(12)
        .background(tint.opacity(0.14), in: .rect(cornerRadius: 14, style: .continuous))
    }
}
