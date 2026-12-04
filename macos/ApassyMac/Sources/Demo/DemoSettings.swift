import Foundation

/// The settings of the demo.
actor DemoSettings: DemoArea {
    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        nil
    }

    func summary() async -> JSONValue { .null }
}
