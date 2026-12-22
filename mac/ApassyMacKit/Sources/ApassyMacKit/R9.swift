import SwiftUI

/// The tokens of design system 0.9 (`Apassy.tokens.json`). The iOS app has an `R9` with the same
/// names; the colors are equal and the sizes are those of the platform.
public enum R9 {
    // Surfaces and text.
    public static let bg = dynamic(0xfcfcfc, 0x0a0a0a)
    public static let panel = dynamic(0xffffff, 0x111111)
    public static let fg = dynamic(0x27272a, 0xf5f5f5)
    public static let mut = dynamic(0x64646c, 0xa3a3a3)
    /// Dividers between rows.
    public static let stroke = dynamic(0xe4e4e7, 0x282828)
    /// Fields, icon tiles, and rows under the pointer.
    public static let raised = dynamic(0xf3f3f5, 0x1b1b1b)
    /// The outline of a card or a control.
    public static let edge = dynamic(0xd1d1d6, 0x393939)

    // Interaction. `blue` is a fill below white text; `link` is text.
    public static let blue = dynamic(0x1b4ed8, 0x346bf1)
    public static let link = dynamic(0x1b4ed8, 0x85b0ff)
    public static let selection = dynamic(0xecf3ff, 0x121d32)
    public static let outline = dynamic(0x97b9fa, 0x33558c)

    // Results. Always show a word or a symbol with the color.
    public static let ok = dynamic(0x007555, 0x43d7a0)
    public static let warn = dynamic(0x945000, 0xffb34c)
    public static let bad = dynamic(0xb91e29, 0xff737b)
    public static let warningBg = dynamic(0xfcf1df, 0x312108)
    public static let dangerBg = dynamic(0xfcebec, 0x301214)
    public static let successBg = dynamic(0xdff6ed, 0x0a2a21)

    /// The horizontal margin in a card.
    public static let inset: CGFloat = 20
    /// The minimum height of a data row in a card. Let the row grow with its text.
    public static let rowHeight: CGFloat = 44
    /// The minimum height of a card header.
    public static let headerHeight: CGFloat = 56
    public static let buttonHeight: CGFloat = 34
    /// The corner radius of a card.
    public static let radius: CGFloat = 16
}
