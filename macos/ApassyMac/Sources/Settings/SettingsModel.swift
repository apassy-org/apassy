import Foundation
import Observation

/// The settings of the window: its data, loaded from the backend
/// (`src/desktop/headless/settings.rs`), reloaded when `state.changes` grows.
@MainActor
@Observable
final class SettingsModel {
    @ObservationIgnored unowned let app: AppModel

    init(app: AppModel) {
        self.app = app
    }

    /// The vault locked: forget everything.
    func clear() {}

    func stateChanged(_ state: BackendState) async {}
}
