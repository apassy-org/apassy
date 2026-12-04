#if DEBUG
import AppKit

/// `-ApassySnapshot <file.png>` (Debug builds): draw the main window into a PNG after the
/// window settles (`-ApassySnapshotDelay <seconds>`, default 3), then quit. A layout check
/// without screen recording rights. shortcut: `cacheDisplay` does not draw vibrancy, so the
/// sidebar comes out blank; check the sidebar on screen. `-ApassyOpenSettings` draws the
/// Settings window; `-ApassyDemoPlace decisions|agents` opens the main window there.
enum Snapshot {
    @MainActor
    static func scheduleIfAsked() {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassySnapshot"), index + 1 < arguments.count else { return }
        let path = arguments[index + 1]
        // Off screen and without a Dock icon: a snapshot run never takes the owner's focus.
        NSApp.setActivationPolicy(.accessory)
        Timer.scheduledTimer(withTimeInterval: 0.05, repeats: true) { _ in
            MainActor.assumeIsolated {
                for window in NSApp.windows where window.frame.origin.x > -10000 {
                    window.setFrameOrigin(NSPoint(x: -20000, y: -20000))
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            // An accessory app without saved window state opens no window at launch: ask
            // for the main one as a click on the Dock icon does (a reopen event to itself).
            guard !NSApp.windows.contains(where: { $0.isVisible && $0.contentView != nil }) else { return }
            let reopen = NSAppleEventDescriptor(
                eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEReopenApplication),
                targetDescriptor: NSAppleEventDescriptor(processIdentifier: getpid()),
                returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
            _ = try? reopen.sendEvent(options: [.noReply], timeout: 1)
        }
        if arguments.contains("-ApassyOpenSettings") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                // The app menu's "Settings…" item (⌘,), as the owner opens it.
                if let menu = NSApp.mainMenu?.items.first?.submenu,
                   let index = menu.items.firstIndex(where: { $0.keyEquivalent == "," }) {
                    menu.performActionForItem(at: index)
                }
            }
        }
        let delay = arguments.firstIndex(of: "-ApassySnapshotDelay").flatMap { Double(arguments[$0 + 1]) } ?? 3
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
            let visible = NSApp.windows.filter { $0.isVisible && $0.contentView != nil }
            let settings = arguments.contains("-ApassyOpenSettings")
                ? visible.first { $0.identifier?.rawValue.localizedCaseInsensitiveContains("settings") == true }
                : nil
            // A sheet is a window of its own: prefer it over its parent.
            let sheet = visible.first { $0.isSheet }
            let question = arguments.contains("-ApassyDemoQuestion")
                ? visible.first { $0.identifier?.rawValue.localizedCaseInsensitiveContains("question") == true }
                : nil
            guard let window = question ?? sheet ?? settings ?? visible.last,
                  let frameView = window.contentView?.superview,
                  let bitmap = frameView.bitmapImageRepForCachingDisplay(in: frameView.bounds) else {
                FileHandle.standardError.write(Data("snapshot: no window\n".utf8))
                exit(1)
            }
            frameView.cacheDisplay(in: frameView.bounds, to: bitmap)
            do {
                try bitmap.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
                exit(0)
            } catch {
                FileHandle.standardError.write(Data("snapshot: \(error)\n".utf8))
                exit(1)
            }
        }
    }
}
#endif
