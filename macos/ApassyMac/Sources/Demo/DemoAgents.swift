import Foundation

/// The agents of the demo.
actor DemoAgents: DemoArea {
    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        nil
    }

    func summary() async -> JSONValue { .null }
}
