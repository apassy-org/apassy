import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI

/// Adding the vault of the Mac to this iPhone (`JoinModel`): one screen per step.
struct JoinFlowView: View {
    @Bindable var model: JoinModel
    @Environment(RootModel.self) private var root: RootModel?
    @State private var passphrase = ""
    /// The owner answered the notification question of the last step.
    @State private var notificationsAnswered = false
    @FocusState private var focused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            switch model.step {
            case .instructions: instructions
            case .scan: scan
            case .name: name
            case .starting: starting
            case .waiting(let join): waiting(join)
            case .passphrase(let team): passphraseStep(team)
            case .faceID: faceID
            case .done(let vault): done(vault)
            case .failed(let title, let message): failed(title, message)
            case .connectWaiting(let join): connectWaiting(join)
            case .connectDone(let confirmer): connectDone(confirmer)
            }
        }
        .animation(reduceMotion ? nil : .snappy, value: model.step)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .r9SurfaceBackground()
        .tint(R9.link)
        #if targetEnvironment(simulator)
            .task { await startFromLaunchArgument() }
            .task(id: model.step) { await finishFromLaunchArgument() }
        #endif
    }

    // MARK: Steps

    private var instructions: some View {
        PairingScreen {
            VStack(spacing: 20) {
                switch model.purpose {
                case .approvals:
                    PairingHero(
                        symbol: "checkmark.seal.fill", title: "Receive requests from your Mac",
                        message: JoinModel.approvalsInstructions)
                    VStack(spacing: 8) {
                        Text(JoinModel.approvalsVaultNote)
                        Text(JoinModel.approvalsICloudNote)
                    }
                    .font(.footnote)
                    .foregroundStyle(R9.mut)
                    .multilineTextAlignment(.center)
                case .vault:
                    PairingHero(
                        symbol: "macbook.and.iphone", title: "Add a vault from your Mac",
                        message: JoinModel.approvalsInstructions)
                case .account:
                    PairingHero(
                        symbol: "person.crop.circle", title: "Join Apassy Connect",
                        message: JoinModel.accountInstructions)
                }
                if let note = model.scanNote {
                    CalloutView(symbol: "exclamationmark.triangle.fill", text: note)
                }
            }
        } actions: {
            Button {
                model.showScanner()
            } label: {
                Label("Scan the QR code", systemImage: "qrcode.viewfinder").frame(maxWidth: .infinity)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .accessibilityIdentifier("join.scan")
            paste
            if model.purpose == .approvals {
                Button {
                    root?.approvalsFromICloud()
                } label: {
                    Label("Vault in iCloud Drive", systemImage: "icloud").frame(maxWidth: .infinity)
                }
                .buttonStyle(R9SecondaryButtonStyle())
            }
            cancelButton
        }
    }

    private var scan: some View {
        PairingScreen {
            VStack(spacing: 20) {
                PairingHero(
                    symbol: "qrcode.viewfinder", title: "Scan the code",
                    message: model.purpose == .account
                        ? JoinModel.accountInstructions : JoinModel.approvalsInstructions)
                CodeScannerPanel(accessibilityLabel: "Camera for the code of the Mac", use: "to read the code of the Mac") {
                    model.handleCode($0)
                }
                if let note = model.scanNote {
                    CalloutView(symbol: "exclamationmark.triangle.fill", text: note)
                }
            }
        } actions: {
            paste
            Button {
                model.step = .instructions
            } label: {
                Text("Back").frame(maxWidth: .infinity)
            }
            .buttonStyle(R9SecondaryButtonStyle())
        }
    }

    private var name: some View {
        PairingScreen(scrollsActions: true) {
            VStack(spacing: 24) {
                PairingHero(
                    symbol: "iphone", title: "Name this iPhone",
                    message: model.joinsAccount
                        ? "Your account shows this name." : "Your Mac shows this name.")
                VStack(alignment: .leading, spacing: 6) {
                    TextField("Name of this iPhone", text: $model.deviceName)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.words)
                        .submitLabel(.continue)
                        .onSubmit { Task { await model.start() } }
                    if let problem = model.deviceNameProblem {
                        Text(problem)
                            .font(.footnote)
                            .foregroundStyle(R9.bad)
                    } else {
                        Text("Change it if you have more than one iPhone.")
                            .font(.footnote)
                            .foregroundStyle(R9.mut)
                    }
                }
            }
        } actions: {
            Button {
                Task { await model.start() }
            } label: {
                Text("Continue").frame(maxWidth: .infinity)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(model.deviceNameProblem != nil)
            cancelButton
        }
    }

    private var starting: some View {
        PairingScreen {
            VStack(spacing: 24) {
                ProgressView()
                    .controlSize(.extraLarge)
                PairingHero(symbol: "network", title: "Sending the code")
            }
        } actions: {
            cancelButton
        }
    }

    private func waiting(_ join: JoinInfo) -> some View {
        PairingScreen {
            VStack(spacing: 24) {
                if let route = model.routeText {
                    // A node on the tailnet (contract node-pairing-v1): the route word of the Mac's sheet.
                    VStack(spacing: 4) {
                        Label(route, systemImage: "point.3.connected.trianglepath.dotted")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(R9.ok)
                        if let line = model.nodeLine {
                            Text(line)
                                .font(.footnote)
                                .foregroundStyle(R9.mut)
                        }
                    }
                    .multilineTextAlignment(.center)
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("join.route")
                }
                let title = JoinModel.wordsTitle(join.words)
                WordCheck(
                    title: model.nodeWords == nil ? title : "1 of 2 · \(title)", words: join.words,
                    place: model.wordsPlace, differ: JoinModel.wordsDiffer)
                if let words = model.nodeWords {
                    VStack(spacing: 24) {
                        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
                        WordCheck(
                            title: "2 of 2 · Check the Node Words", words: words, place: JoinModel.nodeWordsPlace,
                            differ: JoinModel.nodeWordsDiffer)
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("join.nodeWords")
                }
                progress { model.secondsLeft(join, at: $0) }
            }
        } actions: {
            cancelButton
        }
    }

    private func progress(_ secondsLeft: @escaping (Date) -> Int) -> some View {
        VStack(spacing: 8) {
            HStack(spacing: 10) {
                ProgressView()
                Text("Waiting for your Mac")
                    .foregroundStyle(R9.mut)
            }
            TimelineView(.periodic(from: .now, by: 1)) { context in
                Text("The code works for \(WaitClock.text(secondsLeft(context.date))) more")
                    .font(.footnote.monospacedDigit())
                    .foregroundStyle(R9.mut)
            }
            if let note = model.waitNote {
                CalloutView(symbol: "wifi.exclamationmark", text: note)
            }
        }
    }

    private func passphraseStep(_ team: String) -> some View {
        PairingScreen(scrollsActions: true) {
            VStack(spacing: 24) {
                PairingHero(
                    symbol: "key.fill", title: "Type the passphrase of “\(team)”",
                    message: "It is the passphrase that opens this vault on your Mac.")
                VStack(alignment: .leading, spacing: 6) {
                    SecureField("Passphrase", text: $passphrase)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.go)
                        .focused($focused)
                        .onSubmit(finish)
                        .disabled(model.isWorking)
                    if let message = model.passphraseMessage {
                        Text(message)
                            .font(.footnote)
                            .foregroundStyle(R9.bad)
                    }
                }
            }
        } actions: {
            Button(action: finish) {
                Group {
                    if model.isWorking { ProgressView() } else { Text("Open the vault") }
                }
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(model.isWorking || passphrase.isEmpty)
            cancelButton
        }
        .onAppear { focused = true }
    }

    private var faceID: some View {
        PairingScreen {
            PairingHero(
                symbol: model.biometry.symbol, title: "Unlock with \(model.biometry.name)?",
                message:
                    "Apassy keeps the passphrase in the keychain of this iPhone, behind \(model.biometry.name). Without it, you type the passphrase at each unlock. You can change this in Settings.")
        } actions: {
            Button {
                model.turnOnFaceID()
            } label: {
                Label("Unlock with \(model.biometry.name)", systemImage: model.biometry.symbol)
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            Button {
                model.notNow()
            } label: {
                Text("Not now").frame(maxWidth: .infinity)
            }
            .buttonStyle(R9SecondaryButtonStyle())
        }
    }

    /// After a join for approvals, the next step asks for notifications while they are off: the
    /// phone is there to tell the owner in time (ADR 0026 §8, review IOS-03).
    @ViewBuilder
    private func done(_ vault: VaultEntry) -> some View {
        if model.purpose == .approvals, let questions = root?.questions, !questions.notificationsOn,
            !notificationsAnswered
        {
            NotificationsAskScreen(model: questions) { notificationsAnswered = true }
        } else {
            joined(vault)
        }
    }

    private func joined(_ vault: VaultEntry) -> some View {
        PairingScreen {
            VStack(spacing: 20) {
                PairingHero(
                    symbol: "checkmark.seal.fill", tint: R9.ok, title: "“\(vault.name)” is on this iPhone",
                    message: model.syncLine(for: vault))
                VaultUtilityCard {
                    VaultUtilityField("Vault") { Text("Ready") }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("join.vaultState")
                    VStack(alignment: .leading, spacing: 4) {
                        VaultUtilityField("Requests") { Text(model.requests.label) }
                        if let detail = model.requests.detail {
                            Text(detail)
                                .font(.footnote)
                                .foregroundStyle(R9.mut)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.vertical, 10)
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("join.requestsState")
                }
                if let words = model.nodeWords {
                    DisclosureGroup("Check your Mac again") {
                        WordCheck(
                            title: "Node Words", words: words, place: JoinModel.nodeWordsPlace,
                            differ: JoinModel.nodeWordsDifferAfter
                        )
                        .padding(.top, 12)
                    }
                    .frame(minHeight: R9.rowHeight)
                    .accessibilityIdentifier("join.doneNodeWords")
                }
                if let message = model.passphraseMessage {
                    CalloutView(symbol: "exclamationmark.triangle.fill", text: message)
                }
            }
        } actions: {
            Button {
                model.complete()
            } label: {
                Text(model.purpose == .approvals ? "Open Requests" : "Continue").frame(maxWidth: .infinity)
            }
            .buttonStyle(R9PrimaryButtonStyle())
        }
        .sensoryFeedback(.success, trigger: vault.id)
    }

    // MARK: Apassy Connect (plan s7 unit I1): join the account of the Mac. Nothing here buys,
    // subscribes, or links to a page: the account and its plan are managed in Apassy on the Mac.

    private func connectWaiting(_ join: ConnectJoin) -> some View {
        PairingScreen {
            VStack(spacing: 24) {
                WordCheck(
                    title: JoinModel.wordsTitle(join.words), words: join.words,
                    place: "\(join.confirmer) shows the same words. Confirm “\(model.trimmedDeviceName)” there only if every word matches.",
                    differ: JoinModel.wordsDiffer)
                progress { model.secondsLeft(join, at: $0) }
            }
            .accessibilityIdentifier("join.connectWaiting")
        } actions: {
            cancelButton
        }
    }

    private func connectDone(_ confirmer: String) -> some View {
        PairingScreen {
            PairingHero(
                symbol: "checkmark.seal.fill", tint: R9.ok, title: "This iPhone is on Apassy Connect",
                message:
                    "\(confirmer) added it. Settings > Apassy Connect shows the account. Its plan is managed in Apassy on your Mac."
            )
        } actions: {
            LockNotice()
            Button {
                model.complete()
            } label: {
                Text("Continue").frame(maxWidth: .infinity)
            }
            .buttonStyle(R9PrimaryButtonStyle())
        }
        .sensoryFeedback(.success, trigger: confirmer)
    }

    private func failed(_ title: String, _ message: String) -> some View {
        PairingScreen {
            PairingHero(
                symbol: model.offersICloud ? "icloud" : "exclamationmark.triangle.fill",
                tint: model.offersICloud ? R9.link : R9.warn, title: title, message: message)
        } actions: {
            if model.offersICloud {
                Button {
                    Task {
                        await model.endJoin()
                        root?.approvalsFromICloud()
                    }
                } label: {
                    Label("Vault in iCloud Drive", systemImage: "icloud").frame(maxWidth: .infinity)
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .accessibilityIdentifier("join.icloud")
            }
            if model.offersICloud {
                scanAgain.buttonStyle(R9SecondaryButtonStyle())
            } else {
                scanAgain.buttonStyle(R9PrimaryButtonStyle())
            }
            cancelButton
        }
    }

    // MARK: Parts

    private var scanAgain: some View {
        Button("Scan a new code") { model.startAgain() }
    }

    private var paste: some View {
        PasteButton(payloadType: String.self) { strings in
            model.handleCode(strings.first ?? "")
        }
        .buttonBorderShape(.roundedRectangle(radius: R9.buttonRadius))
        .tint(R9.blue)
        .labelStyle(.titleAndIcon)
        .accessibilityHint("Pastes the link that the Mac shows under the QR code")
    }

    @ViewBuilder private var cancelButton: some View {
        LockNotice()
        Button {
            Task { await model.cancel() }
        } label: {
            Text("Cancel").frame(maxWidth: .infinity)
        }
        .buttonStyle(R9SecondaryButtonStyle())
    }

    private func finish() {
        let typed = passphrase
        guard !typed.isEmpty else { return }
        passphrase = ""
        Task { await model.finish(passphrase: typed) }
    }

    #if targetEnvironment(simulator)
        /// A development aid of the Simulator, which has no camera: launch with
        /// `-ApassyJoinLink <link>` and the flow goes on as if the code had been scanned.
        private func startFromLaunchArgument() async {
            guard case .instructions = model.step,
                let text = UserDefaults.standard.string(forKey: "ApassyJoinLink")
            else { return }
            model.handleCode(text)
            await model.start()
        }

        /// With `-ApassyJoinPassphrase <synthetic passphrase>` the passphrase step goes on by
        /// itself, once: for a join with a test relay, where nobody types.
        private func finishFromLaunchArgument() async {
            guard case .passphrase = model.step, !model.isWorking, model.passphraseMessage == nil,
                let typed = UserDefaults.standard.string(forKey: "ApassyJoinPassphrase")
            else { return }
            await model.finish(passphrase: typed)
        }
    #endif
}

/// Words to compare: the words, where the other device shows them, and what to do when they differ.
private struct WordCheck: View {
    let title: String
    let words: [String]
    let place: String
    let differ: String

    var body: some View {
        VStack(spacing: 16) {
            Text(title)
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            SafetyWords(words: words, columns: words.count > 2 ? 2 : 1)
            Text(place)
            Label(differ, systemImage: "exclamationmark.triangle.fill")
                .labelStyle(WarningLabelStyle())
        }
        .foregroundStyle(R9.fg)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }
}

/// The symbol beside the first line; the text starts at the leading edge.
private struct WarningLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            configuration.icon.foregroundStyle(R9.warn).accessibilityHidden(true)
            configuration.title.multilineTextAlignment(.leading)
        }
        .font(.subheadline)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The safety words, large: two of a vault join in one column, six of Apassy Connect in two.
struct SafetyWords: View {
    let words: [String]
    var columns = 1
    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .largeTitle) private var size: CGFloat = 40

    var body: some View {
        Group {
            if columns > 1, !typeSize.isAccessibilitySize {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: columns), spacing: 4) {
                    wordViews(size: size * 0.7)
                }
            } else {
                VStack(spacing: 4) { wordViews(size: columns > 1 ? size * 0.7 : size) }
            }
        }
        .padding(.vertical, 20)
        .frame(maxWidth: .infinity)
        .background(R9.selection, in: .rect(cornerRadius: R9.radius, style: .continuous))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("The words: \(words.joined(separator: ", "))")
    }

    private func wordViews(size: CGFloat) -> some View {
        ForEach(Array(words.enumerated()), id: \.offset) { _, word in
            Text(word)
                .font(.system(size: size, weight: .bold, design: .rounded))
                .minimumScaleFactor(0.5)
                .lineLimit(1)
        }
    }
}
