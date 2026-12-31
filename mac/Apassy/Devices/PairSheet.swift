import ApassyMacKit
import CoreImage.CIFilterBuiltins
import Darwin
import SwiftUI

struct PairSheet: View {
    let model: DevicesModel
    var openConnect: () -> Void = {}

    var body: some View {
        if let pair = model.pairing {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let step = pair.step(at: context.date)
                VStack(spacing: 0) {
                    DeviceFlowHeader(
                        title: pair.kind == .iphone ? "Add an iPhone" : "Add an Apple Watch",
                        icon: pair.kind == .iphone ? "smartphone" : "watch",
                        subtitle: stepNumber(step).map { "Step \($0) of 3" }
                    )
                    VStack(alignment: .leading, spacing: DS.s2) {
                        let choices = model.devices?.choices
                        let routes = choices?.routes ?? []
                        if pair.kind == .iphone, step == nil || step == .code || step == .expired {
                            if routes.count > 1 {
                                PairRoutePicker(model: model, route: pair.route ?? .relay, routes: routes)
                            } else if let note = choices?.macRouteNote {
                                Text(note).font(.callout).foregroundStyle(R9.mut).help(PairChoices.macRouteHelp)
                            }
                        }
                        detail(pair, step: step, now: context.date)
                        if let failure = model.pairFailure, step != .done || failure.code == "busy" {
                            DeviceFeedback(text: failure.message)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .foregroundStyle(R9.fg)
                    .padding(.horizontal, R9.inset)
                    .padding(.vertical, DS.s4)
                    DeviceFlowTray { tray(step) }
                }
            }
            .frame(width: DS.sheet)
            .presentationBackground(R9.panel)
            .interactiveDismissDisabled()
        }
    }

    private func stepNumber(_ step: PairStep?) -> Int? {
        switch step {
        case .code: 1
        case .words, .confirming, .sending: 2
        case .done: 3
        default: nil
        }
    }

    @ViewBuilder
    private func detail(_ pair: PairingMachine, step: PairStep?, now: Date) -> some View {
        switch model.issuingCode ? nil : step {
        case nil:
            if model.pairBusy {
                ProgressView(pair.route == .thisMac ? "Getting this Mac ready…" : "Prepare a pairing code")
            }
        case .code:
            if let started = pair.started {
                HStack(alignment: .top, spacing: DS.s5) {
                    // The code of this Mac holds more routes, so it needs more room.
                    PairQRView(model: model, id: started.pairing, size: pair.route == .thisMac ? 200 : 148)
                    VStack(alignment: .leading, spacing: DS.s2) {
                        if pair.kind == .iphone {
                            if pair.via.contains(.connect) {
                                Text("First add the iPhone to your Connect account.")
                                    .help("Add Device… › Apassy Connect › iPhone. Without it, the iPhone needs Tailscale.")
                            }
                            Text("On the iPhone, choose Connect this iPhone and scan this code.")
                            if let via = pair.viaText {
                                Text(via).font(.callout).foregroundStyle(R9.mut)
                                    .help(model.devices?.choices.text ?? "")
                            }
                        } else {
                            Text("On the paired iPhone, open Apassy and choose Add Apple Watch. Scan this code.")
                            Text("Keep Apassy open on the Apple Watch.").font(.callout).foregroundStyle(R9.mut)
                        }
                        if let expiresAt = pair.expiresAt {
                            let seconds = max(0, Int(ceil(Double(expiresAt) - now.timeIntervalSince1970)))
                            HStack(spacing: DS.s1_5) {
                                Icon(name: "hourglass", size: 14)
                                Text("Code expires in \(seconds / 60):\(String(format: "%02d", seconds % 60))")
                                    .monospacedDigit()
                            }
                            .font(.callout)
                            .foregroundStyle(R9.mut)
                            .accessibilityAddTraits(.updatesFrequently)
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
        case .words, .confirming:
            if let words = pair.status?.words, words.count == 6 {
                let device = pair.kind == .iphone ? "iPhone" : "Apple Watch"
                Text("Check that the \(device) shows the same six words.")
                Grid(horizontalSpacing: DS.s2, verticalSpacing: DS.s2) {
                    GridRow { ForEach(0..<3) { DeviceSafetyWord(word: words[$0]) } }
                    GridRow { ForEach(3..<6) { DeviceSafetyWord(word: words[$0]) } }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Safety words: \(words.joined(separator: ", "))")
                Text("If the words are different, choose They Don’t Match.")
                    .font(.callout).foregroundStyle(R9.mut)
            }
        case .sending:
            ProgressView("Send the pairing keys")
        case .done:
            HStack(spacing: DS.s2) {
                Icon(name: "circle-check").foregroundStyle(Color.successText)
                let name = pair.status?.device?.name ?? (pair.kind == .iphone ? "The iPhone" : "The Apple Watch")
                Text("\(name) can answer requests.").fontWeight(.semibold)
            }
        case .expired:
            Text("The pairing code expired.")
                .onAppear { AccessibilityNotification.Announcement("The pairing code expired.").post() }
        case .refused:
            Text("Apassy refused to pair the device.")
        case .failed:
            if let error = pair.status?.error { Text(error) }
            Text("If the device is in Settings, remove it. Then start again.")
                .font(.callout).foregroundStyle(R9.mut)
        }
    }

    @ViewBuilder
    private func tray(_ step: PairStep?) -> some View {
        if let check = model.ownerCheck {
            switch check.method {
            case .touchID:
                HStack(spacing: DS.s3) {
                    TouchIDGlyph(check: check, model: model, label: check.title, simulated: Self.simulated)
                    OwnerCheckStrip(check: check, model: model, title: check.title)
                }
            case .passphrase:
                PassphraseRow(action: "Confirm", check: check, model: model).id(check.checkID)
            case .unknown:
                Button("Cancel", role: .cancel) { Task { await model.cancel(checkID: check.checkID) } }
            }
        } else {
            HStack(spacing: DS.s2) {
                Spacer()
                switch step {
                case .words:
                    closeButton("Cancel")
                    Button("They Don’t Match") { Task { await model.refusePairing() } }
                        .disabled(model.pairBusy || model.pairing?.status?.words.count != 6)
                    DevicePrimaryButton(title: "They Match", enabled: !model.pairBusy && model.pairing?.status?.words.count == 6) {
                        Task { await model.confirmPairing() }
                    }
                case .expired, .refused:
                    closeButton(closeLabel)
                    retryButton("New Code")
                case .done, .failed:
                    DevicePrimaryButton(title: "Done", enabled: !model.pairBusy) { Task { await model.closePairing() } }
                case .confirming, .sending:
                    ProgressView().controlSize(.small)
                case .code:
                    closeButton(closeLabel)
                    if model.pairFailure != nil, !model.isClosingPairing { retryButton("New Code") }
                case nil:
                    closeButton(closeLabel)
                    if !model.pairBusy {
                        if model.offersRelay {
                            Button("Use Apassy Relay") { Task { await model.choosePairRoute(.relay) } }
                                .help(PairRoute.relay.help)
                        }
                        retryButton("Try Again")
                    }
                }
            }
        }
    }

    private var recovery: DevicesFailure.PairRecovery { model.pairFailure?.pairRecovery ?? .retry }

    private var closeLabel: String { recovery == .close ? "Close" : "Cancel" }

    /// The way out that the failure needs. Without a failure it asks for a code.
    @ViewBuilder
    private func retryButton(_ title: String) -> some View {
        switch recovery {
        case .retry:
            DevicePrimaryButton(title: title, enabled: !model.pairBusy) { Task { await model.newPairingCode() } }
        case .openSettings:
            DevicePrimaryButton(title: "Open Settings…", enabled: !model.pairBusy) {
                Task {
                    await model.closePairing()
                    openConnect()
                }
            }
        case .close:
            EmptyView()
        }
    }

    private func closeButton(_ label: String) -> some View {
        Button(label, role: .cancel) { Task { await model.closePairing() } }
            .keyboardShortcut(.cancelAction)
    }

    private static var simulated: Bool {
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if let flag = arguments.firstIndex(of: "-ApassyFakeCore") {
            return arguments.dropFirst(flag + 1).first == "YES"
        }
        #endif
        return false
    }
}

/// The route of the requests. It is a view of its own: the clock of the sheet does not redraw it
/// while its menu is open.
private struct PairRoutePicker: View {
    let model: DevicesModel
    let route: PairRoute
    let routes: [PairRoute]

    var body: some View {
        Picker("Route", selection: Binding(
            get: { route },
            set: { next in Task { await model.choosePairRoute(next) } }
        )) {
            ForEach(routes) { Text($0.title).help($0.help).tag($0) }
        }
        .fixedSize()
        .help(route.help)
    }
}

private extension PairRoute {
    var title: String { self == .thisMac ? "This Mac" : "Apassy Relay" }

    var help: String {
        self == .thisMac ? "Requests go directly to this Mac." : "Requests go encrypted through the Apassy server."
    }
}

private struct PairQRView: View {
    let model: DevicesModel
    let id: String
    let size: CGFloat
    @State private var image: CGImage?

    var body: some View {
        Group {
            if let image {
                Image(image, scale: 1, label: Text("Pairing code. Scan it with Apassy on the iPhone."))
                    .interpolation(.none)
                    .resizable()
            } else if model.pairFailure == nil {
                ProgressView()
            } else {
                Icon(name: "circle-alert").foregroundStyle(Color.productionText)
            }
        }
        .frame(width: size, height: size)
        .padding(DS.s2)
        .background(.white, in: RoundedRectangle(cornerRadius: DS.rLg))
        .task(id: id) {
            image = nil
            let rendered = await model.pairingCode(id) { try Self.render($0) }
            if !Task.isCancelled { image = rendered }
        }
    }

    private nonisolated static let qrContext = CIContext(options: [.cacheIntermediates: false])

    private nonisolated static func render(_ bytes: UnsafeBufferPointer<UInt8>) throws -> CGImage {
        let storage = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: bytes.count)
        _ = storage.initialize(from: bytes)
        defer {
            if let address = storage.baseAddress { _ = memset_s(address, storage.count, 0, storage.count) }
            storage.deallocate()
        }
        guard let address = storage.baseAddress else { throw QRFailure.render }
        return try render(Data(bytesNoCopy: address, count: storage.count, deallocator: .none))
    }

    private nonisolated static func render(_ data: Data) throws -> CGImage {
        // Render while the input is in scope. The filter and its lazy output do not leave this function.
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        if let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)),
           let image = qrContext.createCGImage(output, from: output.extent) {
            return image
        }
        throw QRFailure.render
    }

    private enum QRFailure: Error { case render }
}

#if DEBUG
#Preview("Pair · Light") {
    PairPreview().preferredColorScheme(.light)
}

#Preview("Pair · Dark") {
    PairPreview().preferredColorScheme(.dark)
}

private struct PairPreview: View {
    @State private var state: FakeDevices.State = .both
    @State private var model: DevicesModel?

    var body: some View {
        VStack {
            Picker("Preview", selection: $state) {
                ForEach(FakeDevices.State.allCases) { Text($0.rawValue).tag($0) }
            }
            if let model { PairSheet(model: model) }
        }
        .task(id: state) {
            let next = DevicesModel.preview(state)
            model = next
            await next.showDevices()
            await next.startPairing(.iphone)
        }
    }
}
#endif
