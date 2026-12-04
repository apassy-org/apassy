import AppKit
import SwiftUI

extension View {
    /// The backend's result line (`state.status`), shown once per message at the bottom of
    /// the window for a few seconds, as the egui toast did. Only the window in front shows
    /// it, and never an error that the window's alert already shows.
    func statusToast() -> some View {
        modifier(StatusToast())
    }
}

private struct StatusToast: ViewModifier {
    @Environment(AppModel.self) private var model
    @Environment(\.controlActiveState) private var activeState
    @State private var shown: BackendState.Status?
    @State private var lastSeq: UInt64?
    @State private var host = HostWindow()

    func body(content: Content) -> some View {
        content
            .background(host)
            .overlay(alignment: .bottom) {
                if let shown, !shown.text.isEmpty {
                    Label(shown.text, systemImage: icon(shown.kind))
                        .labelStyle(.titleAndIcon)
                        .font(.callout)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .background(.regularMaterial, in: Capsule())
                        .overlay(Capsule().strokeBorder(.separator))
                        .shadow(radius: 6, y: 2)
                        .padding(.bottom, 18)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                        .accessibilityAddTraits(.updatesFrequently)
                        .accessibilityIdentifier("statusToast")
                }
            }
            .animation(.snappy, value: shown)
            .onChange(of: model.error) { _, error in
                // The alert says it now: one message, not two.
                if error != nil, shown?.kind == "error" { shown = nil }
            }
            // `initial`: a window that opens later (Settings) takes the line it opens with
            // as seen, and shows the next one.
            .onChange(of: model.state?.status, initial: true) { _, status in
                guard let status else { return }
                defer { lastSeq = status.seq }
                // The first state after the start, or the window's opening, is not news.
                guard let lastSeq, status.seq != lastSeq else { return }
                // Another window is in front (Settings, the main window): it shows the line.
                // A window under its own sheet reads as inactive, and the result of an owner
                // check comes while the check's sheet is still the key window.
                guard activeState != .inactive || host.isUnderKeySheet else { return }
                guard !(status.kind == "error" && model.alertShowsError(status.text)) else { return }
                shown = status
                Task {
                    try? await Task.sleep(for: .seconds(status.kind == "error" ? 6 : 3))
                    if shown == status { shown = nil }
                }
            }
    }

    private func icon(_ kind: String) -> String {
        switch kind {
        case "error": "exclamationmark.octagon.fill"
        case "ok": "checkmark.circle.fill"
        default: "info.circle.fill"
        }
    }
}

/// The window of the toast, to tell a window under its own key sheet (an owner check, the
/// Share sheet) from a window behind another one: both read as `.inactive`.
private struct HostWindow: NSViewRepresentable {
    private let probe = Probe()

    var isUnderKeySheet: Bool {
        guard let window = probe.window, let key = NSApp.keyWindow, key !== window else { return false }
        return sequence(first: key, next: { $0.sheetParent }).contains { $0 === window }
    }

    func makeNSView(context: Context) -> NSView { probe }
    func updateNSView(_ nsView: NSView, context: Context) {}

    private final class Probe: NSView {}
}
