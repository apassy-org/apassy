import AppKit
import SwiftUI

/// The Apassy design system. System controls keep their native metrics.
public enum DS {
    public static let s0_5: CGFloat = 2, s1: CGFloat = 4, s1_5: CGFloat = 6, s2: CGFloat = 8
    public static let s3: CGFloat = 12, s4: CGFloat = 16, s5: CGFloat = 20, s6: CGFloat = 24

    public static let lead: CGFloat = 40, text: CGFloat = s4 + lead + s3
    public static let iconButton: CGFloat = 28, tray: CGFloat = 64
    public static let panel: CGFloat = 440, sheet: CGFloat = 480, quickAccess: CGFloat = 600
    public static let menuBar: CGFloat = 320, switcher: CGFloat = 280
    public static let quickSearch: CGFloat = 52, quickFooter: CGFloat = 32
    public static let sidebar: CGFloat = 196, list: CGFloat = 258
    public static let sidebarMin: CGFloat = 180, sidebarMax: CGFloat = 260
    public static let listMin: CGFloat = 220, listMax: CGFloat = 420, detailMin: CGFloat = 360

    public static let rWindow: CGFloat = 16, rLg: CGFloat = 8, rMd: CGFloat = 6, rSm: CGFloat = 4
    public static let icon: CGFloat = 16, iconLead: CGFloat = 20, signifier: CGFloat = 14
}

public func dynamic(_ light: UInt32, _ dark: UInt32) -> Color {
    Color(nsColor: NSColor(name: nil) { appearance in
        let value = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
        return NSColor(
            srgbRed: CGFloat((value >> 16) & 0xff) / 255,
            green: CGFloat((value >> 8) & 0xff) / 255,
            blue: CGFloat(value & 0xff) / 255,
            alpha: 1
        )
    })
}

public extension Color {
    static let productionText = dynamic(0xc10007, 0xff6467)
    static let successText = dynamic(0x007a55, 0x00d492)
    static let warningText = dynamic(0xbb4d00, 0xffb900)
    static let productionSurface = dynamic(0xfff0f0, 0x432527)
}
