import SwiftUI

struct AgentsListView: View {
    var body: some View {
        ContentUnavailableView("No Agents", systemImage: "cpu")
            .navigationTitle("Agents")
    }
}

struct AgentDetailView: View {
    var body: some View {
        ContentUnavailableView("No Agent Selected", systemImage: "cpu")
    }
}

/// The menu commands of Agents.
struct AgentsCommands: Commands {
    let model: AppModel

    var body: some Commands {
        CommandGroup(after: .sidebar) {}
    }
}
