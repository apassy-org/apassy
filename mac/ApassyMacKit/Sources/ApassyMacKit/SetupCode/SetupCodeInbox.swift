import Foundation
import Observation

/// Keeps a setup link from the moment that macOS delivers it until the owner saved or closed it.
///
/// macOS delivers the link before the app finished its launch, and the vault can be locked. The link
/// holds a secret, so it stays only in memory and for a limited time. A newer link takes its place.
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
        let new: SetupCodeLink
        do throws(SetupCodeLinkError) {
            new = try SetupCodeLink(url)
        } catch {
            // A link that is not valid does not take the place of the one that waits.
            refusal = error.message
            return true
        }
        discard()
        link = new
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

    /// Hands the waiting link to a sheet. End it with `close()` or `putBack()`.
    public func open() -> SetupCodeLink? {
        guard isWaiting else { return nil }
        isWaiting = false
        return link
    }

    /// The owner saved the code or closed the sheet. A newer link still waits.
    public func close() {
        if !isWaiting { discard() }
    }

    /// The vault locked or changed under the open sheet. The link waits again for the rest of its time.
    public func putBack() {
        isWaiting = link != nil
    }

    public func discard() {
        expiry?.cancel()
        expiry = nil
        link = nil
        isWaiting = false
    }

    public func clearRefusal() { refusal = nil }
}
