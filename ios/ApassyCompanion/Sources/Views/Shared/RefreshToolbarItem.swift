import SwiftUI

/// Refresh without the pull, at the trailing edge of the bar of a tab. It has no surface of its own.
struct RefreshToolbarItem: ToolbarContent {
    let isRefreshing: Bool
    /// Another read runs, so a refresh cannot start.
    var isDisabled = false
    /// The bar adds 6 points at each side, so the target is 44 points wide. Its height is that of the bar.
    var minWidth: CGFloat = 32
    let action: () -> Void

    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button(action: action) {
                Image("icon-refresh").resizable().scaledToFit().frame(width: 18, height: 18)
                    .frame(minWidth: minWidth, minHeight: 44)
                    .contentShape(.rect)
            }
            .tint(R9.mut)
            .disabled(isRefreshing || isDisabled)
            .accessibilityLabel("Refresh")
            .accessibilityValue(isRefreshing ? "Refreshing" : "")
        }
        .sharedBackgroundVisibility(.hidden)
    }
}
