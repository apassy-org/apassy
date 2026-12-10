import AppKit
import ApassyMacKit
import SwiftUI

struct NoticesRoot: View, AppDomain {
    private static var model: NoticesModel?
    @Environment(NoticesModel.self) private var notices: NoticesModel?

    static func start(_ context: DomainContext) {
        guard model == nil else { return }
        let model = NoticesModel(core: context.core)
        self.model = model
        model.start()
    }

    static func stop() {
        model?.stop()
        model = nil
    }

    static func receive(_ event: CoreEvent) async {
        model?.receive(event)
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return NoticesEnvironment(model: model)
    }

    var body: some View {
        if let notices, let newest = notices.newest {
            NoticesBand(notice: newest, more: notices.moreLabel) {
                Task { await notices.dismiss(newest.id) }
            }
            .background(alignment: .topLeading) {
                NoticeWindowProbe { active in notices.setWindowActive(active) }
                    .frame(width: 0, height: 0)
                    .accessibilityHidden(true)
            }
            .onChange(of: notices.windowActive ? newest.id : nil, initial: true) {
                if let notice = notices.takeAnnouncement() {
                    AccessibilityNotification.Announcement(notice.spokenText).post()
                }
            }
            .onDisappear { notices.setWindowActive(false) }
        }
    }
}

private struct NoticesEnvironment: ViewModifier {
    let model: NoticesModel?

    func body(content: Content) -> some View {
        content.environment(model)
    }
}

private struct NoticeWindowProbe: NSViewRepresentable {
    let onActivity: @MainActor (Bool) -> Void

    func makeNSView(context: Context) -> Probe {
        let probe = Probe()
        probe.onActivity = onActivity
        return probe
    }

    func updateNSView(_ probe: Probe, context: Context) {
        probe.onActivity = onActivity
    }

    final class Probe: NSView {
        var onActivity: (@MainActor (Bool) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let center = NotificationCenter.default
            center.removeObserver(self)
            if let window {
                for name in [
                    NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification,
                    NSWindow.didChangeOcclusionStateNotification,
                    NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification,
                ] {
                    center.addObserver(self, selector: #selector(report), name: name, object: window)
                }
            }
            report()
        }

        @objc private func report() {
            Task { @MainActor [weak self] in
                guard let self else { return }
                let active = window.map {
                    $0.isKeyWindow && $0.isVisible && !$0.isMiniaturized && $0.occlusionState.contains(.visible)
                } ?? false
                onActivity?(active)
            }
        }
    }
}
