import SwiftUI

struct DecisionsListView: View {
    var body: some View {
        ContentUnavailableView("No Decisions", systemImage: "checkmark.shield")
            .navigationTitle("Decisions")
    }
}

struct DecisionDetailView: View {
    var body: some View {
        ContentUnavailableView("No Decision Selected", systemImage: "checkmark.shield")
    }
}

/// The menu commands of Decisions.
struct DecisionsCommands: Commands {
    let model: AppModel

    var body: some Commands {
        CommandGroup(after: .sidebar) {}
    }
}

/// The scenes of Decisions besides the main window (the floating question window).
struct DecisionsScenes: Scene {
    let model: AppModel

    var body: some Scene {
        WindowGroup("Question", id: "question", for: String.self) { _ in
            EmptyView()
        }
        .windowResizability(.contentSize)
    }
}
