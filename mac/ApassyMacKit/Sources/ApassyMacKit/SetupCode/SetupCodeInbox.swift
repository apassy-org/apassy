import Foundation
import Observation

/// Keeps a setup link from the moment that macOS delivers it until the main window can show it.
///
/// macOS delivers the link before the app finished its launch, and the vault can be locked. The link
/// holds a secret, so it waits only in memory and for a limited time. A newer link takes its place.
@MainActor @Observable
public final class SetupCodeInbox {
    public static let lifetime: Duration = .seconds(600)

    /// True while a link waits for the vault to unlock or for another sheet to close.
    public private(set) var isWaiting = false
    /// Changes with each link, so a second link after a closed sheet opens again.
    public private(set) var sequence: UInt64 = 0
    /// Why the last link cannot be used.
    public private(set) var refusal: String?

    @ObservationIgnored private var link: SetupCodeLink?
    @ObservationIgnored private var expiry: Task<Void, Never>?
    @ObservationIgnored private let sleep: @Sendable (Duration) async throws -> Void

    public init(sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }) {
        self.sleep = sleep
    }

    /// Takes a link from macOS. It returns false for a link that is not for this inbox.
    @discardableResult
    public func receive(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == SetupCodeLink.scheme else { return false }
        discard()
        do throws(SetupCodeLinkError) {
            link = try SetupCodeLink(url)
        } catch {
            refusal = error.message
            return true
        }
        refusal = nil
        isWaiting = true
        sequence &+= 1
        expiry = Task { [weak self, sleep] in
            do { try await sleep(Self.lifetime) } catch { return }
            guard !Task.isCancelled else { return }
            self?.discard()
        }
        return true
    }

    /// Hands the link over once.
    public func take() -> SetupCodeLink? {
        defer { discard() }
        return link
    }

    public func discard() {
        expiry?.cancel()
        expiry = nil
        link = nil
        isWaiting = false
    }

    public func clearRefusal() { refusal = nil }
}
