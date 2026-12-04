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

    func body(content: Content) -> some View {
        content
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
            .onChange(of: model.state?.status) { _, status in
                guard let status else { return }
                defer { lastSeq = status.seq }
                // The first state after the start is not news.
                guard let lastSeq, status.seq != lastSeq else { return }
                // Another window is in front (Settings, the main window): it shows the line.
                guard activeState != .inactive else { return }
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
