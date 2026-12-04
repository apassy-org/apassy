#if DEBUG
import AppKit

/// `-ApassySnapshot <file.png>` (Debug builds): draw the main window into a PNG after the
/// window settles (`-ApassySnapshotDelay <seconds>`, default 3), then quit. A layout check
/// without screen recording rights. shortcut: `cacheDisplay` does not draw vibrancy, so the
/// sidebar comes out blank; check the sidebar on screen.
enum Snapshot {
    @MainActor
    static func scheduleIfAsked() {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassySnapshot"), index + 1 < arguments.count else { return }
        let path = arguments[index + 1]
        let delay = arguments.firstIndex(of: "-ApassySnapshotDelay").flatMap { Double(arguments[$0 + 1]) } ?? 3
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
            // A sheet is a window of its own: draw the frontmost visible one.
            guard let window = NSApp.windows.last(where: { $0.isVisible && $0.contentView != nil }),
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
