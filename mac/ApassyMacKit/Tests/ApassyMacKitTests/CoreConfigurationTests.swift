import Foundation
import Testing
@testable import ApassyMacKit

@Test func debugCoreConfigurationCreatesPrivateDirectories() throws {
    let files = FileManager.default
    let root = files.temporaryDirectory.appending(path: "apassy-config-\(UUID())", directoryHint: .isDirectory)
    try files.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? files.removeItem(at: root) }

    let first = try CoreConfiguration.forApp(debug: true, environment: [:], temporaryRoot: root)
    let second = try CoreConfiguration.forApp(debug: true, release: "swiftui", environment: [:], temporaryRoot: root)
    #expect(first.usesTemporaryData)
    #expect(second.usesTemporaryData)

    let firstJSON = try configurationJSON(first)
    let secondJSON = try configurationJSON(second)
    let firstPath = try #require(firstJSON["data_dir"] as? String)
    let secondPath = try #require(secondJSON["data_dir"] as? String)
    #expect(firstPath != secondPath)
    for path in [firstPath, secondPath] {
        try #require(URL(fileURLWithPath: path).deletingLastPathComponent().path == root.path)
        let attributes = try files.attributesOfItem(atPath: path)
        #expect(attributes[.type] as? FileAttributeType == .typeDirectory)
        #expect(attributes[.posixPermissions] as? Int == 0o700)
    }
}

@Test func debugCoreConfigurationUsesTheExplicitDataDirectory() throws {
    let path = "/private/tmp/apassy-test-data"
    let configuration = try CoreConfiguration.forApp(debug: true, environment: ["APASSY_DEBUG_DATA_DIR": path])
    let fields = try configurationJSON(configuration)
    #expect(fields["data_dir"] as? String == path)
    #expect(!configuration.usesTemporaryData)
}

@Test func debugCoreConfigurationRejectsARelativeDataDirectory() {
    #expect(throws: CoreError.self) {
        try CoreConfiguration.forApp(debug: true, environment: ["APASSY_DEBUG_DATA_DIR": "relative"])
    }
}

@Test(arguments: [nil, "", "egui", "SWIFTUI"] as [String?])
func releaseCoreConfigurationWithoutSwiftUIUsesTemporaryData(_ release: String?) throws {
    let files = FileManager.default
    let root = files.temporaryDirectory.appending(path: "apassy-config-\(UUID())", directoryHint: .isDirectory)
    try files.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? files.removeItem(at: root) }

    let configuration = try CoreConfiguration.forApp(
        debug: false, release: release, environment: ["APASSY_DEBUG_DATA_DIR": "relative"], temporaryRoot: root
    )
    #expect(configuration.usesTemporaryData)
    let fields = try configurationJSON(configuration)
    let path = try #require(fields["data_dir"] as? String)
    try #require(URL(fileURLWithPath: path).deletingLastPathComponent().path == root.path)
    let attributes = try files.attributesOfItem(atPath: path)
    #expect(attributes[.type] as? FileAttributeType == .typeDirectory)
    #expect(attributes[.posixPermissions] as? Int == 0o700)
}

@Test func releaseCoreConfigurationWithSwiftUIUsesTheInstalledConfiguration() throws {
    let configuration = try CoreConfiguration.forApp(
        debug: false, release: "swiftui", environment: ["APASSY_DEBUG_DATA_DIR": "/private/tmp/apassy-test-data"]
    )
    guard case .installed(node: true, realHostHome: true) = configuration else {
        Issue.record("The installed app must get the node and the real host home.")
        return
    }
    let fields = try configurationJSON(configuration)
    #expect(fields["data_dir"] is NSNull)
    #expect(fields["start_broker"] as? Bool == true)
    #expect(fields["updates"] as? Bool == UpdatesDomain.startForInstalledApp)
    #expect(fields["node"] as? Bool == true)
    #expect(fields["real_host_home"] as? Bool == true)
    #expect(!configuration.usesTemporaryData)
}

@Test(arguments: [
    (true, "swiftui" as String?, false),
    (true, "swiftui" as String?, true),
    (true, nil as String?, false),
    (false, nil as String?, false),
    (false, nil as String?, true),
    (false, "egui" as String?, false),
    (false, "SWIFTUI" as String?, false),
])
func onlyTheInstalledAppGetsRealDataHostHomeOrNode(debug: Bool, release: String?, explicitDirectory: Bool) throws {
    let files = FileManager.default
    let root = files.temporaryDirectory.appending(path: "apassy-config-\(UUID())", directoryHint: .isDirectory)
    try files.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? files.removeItem(at: root) }

    let environment = explicitDirectory ? ["APASSY_DEBUG_DATA_DIR": root.path] : [:]
    let configuration = try CoreConfiguration.forApp(
        debug: debug, release: release, environment: environment, temporaryRoot: root
    )
    let fields = try configurationJSON(configuration)
    let path = try #require(fields["data_dir"] as? String)
    #expect(path.hasPrefix(root.path))
    #expect(fields["node"] as? Bool == false)
    #expect(fields["real_host_home"] as? Bool == false)
    #expect(fields["updates"] as? Bool == false)
}

@Test func explicitInstalledConfigurationEncodesNodeAndHostHome() throws {
    let enabled = try configurationJSON(.installed(node: true, realHostHome: true))
    #expect(enabled["data_dir"] is NSNull)
    #expect(enabled["node"] as? Bool == true)
    #expect(enabled["real_host_home"] as? Bool == true)
    let isolated = try configurationJSON(.directory(URL(fileURLWithPath: "/private/tmp/apassy-test-data")))
    #expect(isolated["node"] as? Bool == false)
    #expect(isolated["real_host_home"] as? Bool == false)
}

private func configurationJSON(_ configuration: CoreConfiguration) throws -> [String: Any] {
    let data = try JSONEncoder().encode(configuration)
    return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}
