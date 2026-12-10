import AppKit

/// Copies one secret as concealed text and removes it again: after a time limit,
/// or at once when its sheet ends (confirm, refuse, cancel, expiry, lock).
/// It removes only its own copy: if anything else was copied since, it changes nothing.
@MainActor
public final class ConcealedClipboard {
    private let board: NSPasteboard
    private let limit: Duration
    private var change: Int?
    private var timer: Task<Void, Never>?

    public init(board: NSPasteboard = .general, limit: Duration = .seconds(30)) {
        self.board = board
        self.limit = limit
    }

    public var holdsCopy: Bool { change != nil && board.changeCount == change }

    public func copy(_ value: String) {
        guard !value.isEmpty else { return }
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        board.clearContents()
        board.writeObjects([item])
        change = board.changeCount
        timer?.cancel()
        timer = Task { [weak self, limit] in
            try? await Task.sleep(for: limit)
            guard !Task.isCancelled else { return }
            self?.clear()
        }
    }

    public func clear() {
        timer?.cancel()
        timer = nil
        if let change, board.changeCount == change { board.clearContents() }
        change = nil
    }
}
