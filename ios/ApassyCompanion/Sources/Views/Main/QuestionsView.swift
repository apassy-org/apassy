import ApassyCompanionKit
import ApassyVaultKit
import SwiftUI
import UIKit

/// Connect a vault from iCloud Drive to its notifications team: the link of the Mac, the two
/// safety words while the Mac confirms, then done.
struct ConnectQuestionsView: View {
    @Bindable var model: QuestionsModel
    /// A device link that another flow read (`RootModel.connectInstead`): it connects at once.
    var initialCode: String?
    @State private var link = ""
    /// The owner answered the notification question after the connection.
    @State private var notificationsAnswered = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            R9Form {
                switch model.attach {
                case nil, .failed:
                    Section {
                        TextField("Name of this iPhone", text: $model.deviceName)
                            .textInputAutocapitalization(.words)
                            .autocorrectionDisabled()
                    } header: {
                        R9SectionHeader("Name of this iPhone")
                    } footer: {
                        Text(
                            JoinModel.deviceNameProblem(model.deviceName)
                                ?? "Your Mac shows this name, so two devices are told apart.")
                    }
                    Section {
                        CodeScannerPanel(
                            accessibilityLabel: "Camera for the device link", use: "to read the link of your Mac"
                        ) { code in
                            link = code
                            Task { await model.startAttach(link: code) }
                        }
                        .frame(minHeight: 240)
                        TextField("Or paste the link", text: $link, axis: .vertical)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        // Any text: a text that is not an Apassy code gets its one plain line.
                        Button("Connect") { Task { await model.startAttach(link: link) } }
                            .disabled(link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    } footer: {
                        if case .failed(let message) = model.attach {
                            Text(message).foregroundStyle(R9.bad)
                        } else {
                            Text("\(ApassyCode.macPlace) After a reinstall, remove the old iPhone there first.")
                        }
                    }
                case .companion:
                    Section { ProgressView("Opening Wi-Fi pairing…") }
                case .connect:
                    Section { ProgressView("Opening Apassy Connect…") }
                case .starting:
                    Section { ProgressView("Connecting…") }
                case .waiting(let info):
                    Section {
                        Text(info.words.joined(separator: " "))
                            .font(.largeTitle.bold())
                            .frame(maxWidth: .infinity)
                    } header: {
                        R9SectionHeader("Your Mac shows these words")
                    } footer: {
                        Text("Your Mac shows them where you made the code. Confirm there only if every word matches. If a word differs, select Cancel here and choose They Don’t Match on the Mac: another device may have read the code.")
                        if let notice = model.attachNotice { Text(notice).foregroundStyle(R9.warn) }
                    }
                case .attached:
                    Section {
                        Label("Connected. Requests from your Mac appear on this iPhone on any network.", systemImage: "checkmark.circle")
                    }
                    // The next step asks for notifications while they are off (review IOS-03).
                    if !model.notificationsOn && !notificationsAnswered {
                        NotificationsAskSection(model: model) { notificationsAnswered = true }
                    } else {
                        Section { Button("Open Requests") { dismiss() } }
                        RequestsNotificationSettings(model: model)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .r9SurfaceBackground()
            .navigationTitle("Connect this iPhone")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if model.attach == .companion || model.handsOn {
                        EmptyView()
                    } else if model.attach == .attached {
                        Button("Done") { dismiss() }
                    } else {
                        Button("Cancel") {
                            model.cancelAttach()
                            dismiss()
                        }
                    }
                }
            }
            .task {
                guard let initialCode else { return }
                link = initialCode
                await model.startAttach(link: initialCode)
            }
            #if targetEnvironment(simulator)
            .task {
                if ProcessInfo.processInfo.arguments.contains("-ApassyPreviewVault"),
                    let link = UserDefaults.standard.string(forKey: "ApassyConnectLink") {
                    await model.startAttach(link: link)
                }
            }
            #endif
            // A companion link or a Connect code goes to its own flow once this sheet closes.
            .onChange(of: model.attach) { _, step in
                if step == .companion || model.handsOn { dismiss() }
            }
        }
        .r9Sheet()
    }
}

extension View {
    /// Read the questions and wait for new ones while the app is not in the background.
    func questionsPolling(_ model: QuestionsModel?) -> some View {
        modifier(QuestionsPolling(model: model))
    }
}

private struct QuestionsPolling: ViewModifier {
    let model: QuestionsModel?
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content
            .task(id: CoverPolicy.polls(in: AppPhase(scenePhase))) {
                if CoverPolicy.polls(in: AppPhase(scenePhase)), let model { await model.watch() }
            }
    }
}

/// The Decisions tab of the vault (ADR 0026 §8): `DecisionsView`, with the questions through the
/// relay and the runs of the Mac on this Wi-Fi in one list. The tab shell calls this initializer.
struct ApprovalsHub: View {
    let questions: QuestionsModel?
    let companion: AppModel
    var onSettings: (() -> Void)?
    var isPresented = false

    var body: some View {
        DecisionsView(questions: questions, companion: companion, onSettings: onSettings, isPresented: isPresented)
    }
}

/// The question right after a pairing for approvals: notifications, with one line on why. Turn On
/// asks iOS, an explicit owner action (`QuestionsModel.setNotifications`).
enum NotificationsAsk {
    static let title = "Get notified when an agent asks?"
    static let why = "So you see requests in time."
    static let turnOn = "Turn On Notifications"
    static let notNow = "Not Now"
}

/// `NotificationsAsk` as the last screen of the join flow.
struct NotificationsAskScreen: View {
    let model: QuestionsModel
    let answered: () -> Void
    @State private var working = false

    var body: some View {
        PairingScreen {
            PairingHero(symbol: "bell.badge.fill", title: NotificationsAsk.title, message: NotificationsAsk.why)
        } actions: {
            Button {
                working = true
                Task {
                    await model.setNotifications(true)
                    working = false
                    answered()
                }
            } label: {
                Text(NotificationsAsk.turnOn)
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(working)
            Button(NotificationsAsk.notNow, action: answered)
                .buttonStyle(R9SecondaryButtonStyle())
                .disabled(working)
        }
    }
}

/// `NotificationsAsk` as a section of "Connect this iPhone".
struct NotificationsAskSection: View {
    let model: QuestionsModel
    let answered: () -> Void
    @State private var working = false

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 4) {
                Text(NotificationsAsk.title).font(.headline)
                Text(NotificationsAsk.why).foregroundStyle(R9.mut)
            }
            .accessibilityElement(children: .combine)
            Button(NotificationsAsk.turnOn) {
                working = true
                Task {
                    await model.setNotifications(true)
                    working = false
                    answered()
                }
            }
            .bold()
            .disabled(working)
            Button(NotificationsAsk.notNow, action: answered)
                .disabled(working)
        }
    }
}

/// The owner's choice and what iOS makes of it, in Settings and at the end of "Connect this iPhone".
struct RequestsNotificationSettings: View {
    let model: QuestionsModel
    var showsHeader = true
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    @Environment(RootModel.self) private var root: RootModel?

    var body: some View {
        let look = NotificationsLook.of(model.notificationStatus)
        Section {
            if look.isBlocked {
                LabeledContent("Request notifications", value: look.value)
                    .accessibilityIdentifier("notifications.blocked")
            } else {
                Toggle("Request notifications", isOn: Binding(
                    get: { model.notificationsOn },
                    set: { enabled in
                        // The demo registers no push and asks iOS for nothing.
                        if root?.isDemo == true { root?.showNotAvailableInDemo(); return }
                        Task { await model.setNotifications(enabled) }
                    }))
                .accessibilityIdentifier("notifications.requests")
            }
            if let permission = look.permission { LabeledContent("iOS permission", value: permission) }
            if let line = look.line {
                HStack(alignment: .firstTextBaseline, spacing: R9RowIcon.spacing) {
                    if look.isProblem { R9RowIcon("exclamationmark.triangle.fill", color: R9.warn) }
                    SettingsNote(line)
                }
            }
            if model.notificationNeedsSettings {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
            }
            if look.isBlocked {
                Button("Stop asking for notifications") { Task { await model.setNotifications(false) } }
                    .accessibilityIdentifier("notifications.turnOff")
            }
            if model.notificationCanRetry {
                Button("Retry registration") { Task { await model.retryNotifications() } }
            }
            if let pending = model.notificationsPendingText { SettingsNote(pending) }
        } header: {
            if showsHeader { R9SectionHeader("Notifications") }
        } footer: {
            Text("An alert comes when an agent waits for you, and says only “A question is waiting”. Apple receives no request, vault, or agent details. Registration does not guarantee delivery.")
        }
        .tint(R9.blue)
        .task { await model.refreshNotificationStatus() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { Task { await model.refreshNotificationStatus() } }
        }
    }
}
