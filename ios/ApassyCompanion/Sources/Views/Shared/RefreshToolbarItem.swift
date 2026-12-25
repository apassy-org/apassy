import SwiftUI

/// Refresh without the pull, at the trailing edge of the bar of a tab. It has no surface of its own.
struct RefreshToolbarItem: ToolbarContent {
    let isRefreshing: Bool
    /// Another read runs, so a refresh cannot start.
    var isDisabled = false
    let action: () -> Void

    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button(action: action) {
                Image("icon-refresh").resizable().scaledToFit().frame(width: 18, height: 18)
            }
            .tint(R9.mut)
            .disabled(isRefreshing || isDisabled)
            .accessibilityLabel("Refresh")
            .accessibilityValue(isRefreshing ? "Refreshing" : "")
        }
        .sharedBackgroundVisibility(.hidden)
    }
}
