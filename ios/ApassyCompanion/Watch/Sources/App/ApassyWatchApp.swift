// Apassy on the Apple Watch (ADR 0039).
//
// The watch answers access requests and, since ADR 0051, run questions: Deny, or Allow Once while it
// is unlocked on the wrist when the asking Mac allows it, never a lasting answer and never a delete.
// Open on iPhone hands the question to the iPhone. It holds no credential, and has its own relay key
// and answer key. The iPhone scans the Connect code of the Mac and hands it to the watch; the owner
// confirms on the Mac.

import ApassyVaultDemo
import ApassyVaultKit
import SwiftUI
import WatchKit

@main
struct ApassyWatchApp: App {
    @WKApplicationDelegateAdaptor(WatchAppDelegate.self) private var delegate
    @State private var model: WatchAppModel
    @State private var notifications: WatchNotificationsModel
    @State private var receiver: WatchLinkReceiver
    @Environment(\.scenePhase) private var scenePhase

    init() {
        let (model, notifications) = WatchLaunch.makeModels()
        _model = State(initialValue: model)
        _notifications = State(initialValue: notifications)
        let receiver = WatchLinkReceiver { link in await model.receiveLink(link) }
        _receiver = State(initialValue: receiver)
        // Open on iPhone of a run question; the demo talks to no iPhone.
        if !WatchLaunch.isDemo {
            model.requests.runs.setHandoff { locator in await receiver.openOnIPhone(locator) }
        }
        let registrar = WatchPushRegistrar.shared
        registrar.onToken = { token in Task { await notifications.receiveToken(token) } }
        registrar.onFailure = { message in notifications.registrationFailed(message) }
    }

    var body: some Scene {
        WindowGroup {
            WatchRootView(model: model)
                .environment(notifications)
                .environment(\.watchSampleNote, WatchLaunch.isDemo ? DemoWatch.wristNote : nil)
                // The demo takes no Connect code from the iPhone and reports nothing to it.
                .onAppear { if !WatchLaunch.isDemo { receiver.activate() } }
                .onChange(of: model.connectionReport, initial: true) { _, report in
                    if !WatchLaunch.isDemo { receiver.publish(report) }
                }
        }
        .onChange(of: scenePhase, initial: true) { _, phase in
            // While the setting is on, each activation registers again: the replica is open now.
            // The demo registers nothing: it talks to no iPhone and no core.
            if phase == .active, !WatchLaunch.isDemo { Task { await notifications.refresh() } }
        }
    }
}
