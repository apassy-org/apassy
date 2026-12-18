import ApassyMacKit
import CoreImage.CIFilterBuiltins
import Darwin
import SwiftUI

struct PairSheet: View {
    let model: DevicesModel

    var body: some View {
        if let pair = model.pairing {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let step = pair.step(at: context.date)
                VStack(spacing: 0) {
                    header(pair, step: step)
                    VStack(alignment: .leading, spacing: DS.s2) {
                        detail(pair, step: step, now: context.date)
                        if let failure = model.pairFailure, step != .done || failure.code == "busy" {
                            DeviceFeedback(text: failure.message)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, DS.s5 + DS.lead + DS.s3)
                    .padding(.trailing, DS.s5)
                    .padding(.bottom, DS.s5)
                    tray(step)
                        .padding(.horizontal, DS.s5)
                        .frame(maxWidth: .infinity)
                        .frame(minHeight: DS.tray)
                        .background(.quaternary.opacity(0.6))
                }
            }
            .frame(width: DS.sheet)
            .interactiveDismissDisabled()
        }
    }

    private func header(_ pair: PairingMachine, step: PairStep?) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: pair.kind == .iphone ? "smartphone" : "watch", size: DS.lead)
            VStack(alignment: .leading, spacing: 1) {
                Text(pair.kind == .iphone ? "Add an iPhone" : "Add an Apple Watch")
                    .font(.system(size: 15, weight: .semibold))
                if let number = stepNumber(step) {
                    Text("Step \(number) of 3").font(.callout).foregroundStyle(.secondary)
                }
            }
            Spacer()
        }
        .padding(DS.s5)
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
        switch step {
        case nil:
            if model.pairBusy { ProgressView("Prepare a pairing code") }
        case .code:
            if let started = pair.started {
                HStack(alignment: .top, spacing: DS.s5) {
                    PairQRView(model: model, id: started.pairing)
                    VStack(alignment: .leading, spacing: DS.s2) {
                        if pair.kind == .iphone {
                            Text("On the iPhone, open Apassy and choose Add This iPhone. Scan this code.")
                        } else {
                            Text("On the paired iPhone, open Apassy and choose Add Apple Watch. Scan this code.")
                            Text("Keep Apassy open on the Apple Watch.").font(.callout).foregroundStyle(.secondary)
                        }
                        if let expiresAt = pair.expiresAt {
                            let seconds = max(0, Int(ceil(Double(expiresAt) - now.timeIntervalSince1970)))
                            HStack(spacing: DS.s1_5) {
                                Icon(name: "hourglass", size: 14)
                                Text("Code expires in \(seconds / 60):\(String(format: "%02d", seconds % 60))")
                                    .monospacedDigit()
                            }
                            .font(.callout)
                            .foregroundStyle(.secondary)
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
                    GridRow { ForEach(0..<3) { wordChip(words[$0]) } }
                    GridRow { ForEach(3..<6) { wordChip(words[$0]) } }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Safety words: \(words.joined(separator: ", "))")
                Text("If the words are different, choose They Don’t Match.")
                    .font(.callout).foregroundStyle(.secondary)
                if pair.kind == .watch {
                    // ADR 0039 section 2, as amended by ADR 0051.
                    Text("This watch can allow one run or one access request at a time while it is unlocked on a wrist, including production. It cannot delete, remember an answer, or change access.")
                        .font(.callout).foregroundStyle(.secondary)
                }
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
                .font(.callout).foregroundStyle(.secondary)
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
                    .padding(.vertical, DS.s2)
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
                    PrimaryButton(title: "They Match", enabled: !model.pairBusy && model.pairing?.status?.words.count == 6) {
                        Task { await model.confirmPairing() }
                    }
                case .expired, .refused:
                    closeButton("Cancel")
                    PrimaryButton(title: "New Code", enabled: !model.pairBusy) { Task { await model.newPairingCode() } }
                case .done, .failed:
                    PrimaryButton(title: "Done", enabled: !model.pairBusy) { Task { await model.closePairing() } }
                case .confirming, .sending:
                    ProgressView().controlSize(.small)
                case .code:
                    closeButton("Cancel")
                    if model.pairFailure != nil, !model.isClosingPairing {
                        PrimaryButton(title: "New Code", enabled: !model.pairBusy) { Task { await model.newPairingCode() } }
                    }
                case nil:
                    closeButton("Cancel")
                    if !model.pairBusy {
                        PrimaryButton(title: "Try Again") { Task { await model.newPairingCode() } }
                    }
                }
            }
        }
    }

    private func closeButton(_ label: String) -> some View {
        Button(label, role: .cancel) { Task { await model.closePairing() } }
            .keyboardShortcut(.cancelAction)
    }

    private func wordChip(_ word: String) -> some View {
        Text(word)
            .font(.system(size: 13, weight: .medium, design: .monospaced))
            .frame(width: 96, height: 28)
            .background(RoundedRectangle(cornerRadius: DS.rLg).fill(.quaternary))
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

private struct PairQRView: View {
    let model: DevicesModel
    let id: String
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
        .frame(width: 148, height: 148)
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
    @State private var model = DevicesModel.preview()

    var body: some View {
        PairSheet(model: model)
            .task { await model.startPairing(.iphone) }
    }
}
#endif
