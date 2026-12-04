import Foundation

/// The decisions of the demo.
actor DemoDecisions: DemoArea {
    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        nil
    }

    func summary() async -> JSONValue { .null }
}
