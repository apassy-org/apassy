import Foundation
import Observation

/// The decisions of the window: its data, loaded from the backend
/// (`src/desktop/headless/decisions.rs`), reloaded when `state.changes` grows.
@MainActor
@Observable
final class DecisionsModel {
    @ObservationIgnored unowned let app: AppModel

    init(app: AppModel) {
        self.app = app
    }

    /// The vault locked: forget everything.
    func clear() {}

    func stateChanged(_ state: BackendState) async {}
}

extension DecisionsModel {
    /// The red count of the sidebar: what blocks agents now.
    var badge: Int { 0 }
}
