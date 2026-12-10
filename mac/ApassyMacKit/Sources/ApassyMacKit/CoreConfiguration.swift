import Foundation

public enum CoreConfiguration: Encodable {
    case standard
    case installed(node: Bool, realHostHome: Bool)
    case directory(URL)
    case temporary(URL)

    public var usesTemporaryData: Bool {
        if case .temporary = self { true } else { false }
    }

    public static func forApp(
        debug: Bool,
        release: String? = nil,
        environment: [String: String],
        temporaryRoot: URL = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
    ) throws -> Self {
        // Only the installed app uses the owner's data, host home and the Apassy node.
        if !debug && release == "swiftui" {
            return .installed(node: RemoteDomain.startForInstalledApp, realHostHome: true)
        }
        if debug, let path = environment["APASSY_DEBUG_DATA_DIR"] {
            guard path.hasPrefix("/") else {
                throw CoreError.transportFailed("APASSY_DEBUG_DATA_DIR must be an absolute path.")
            }
            return .directory(URL(fileURLWithPath: path, isDirectory: true))
        }

        // The socket paths must fit in the 104-byte macOS limit.
        let directory = temporaryRoot.appending(path: "apassy-next-\(UUID())", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
        )
        return .temporary(directory)
    }

    private enum CodingKeys: String, CodingKey {
        case dataDirectory = "data_dir"
        case startBroker = "start_broker"
        case updates
        case node
        case realHostHome = "real_host_home"
    }

    public func encode(to encoder: any Encoder) throws {
        let directory: URL?
        let node: Bool
        let realHostHome: Bool
        switch self {
        case .standard: (directory, node, realHostHome) = (nil, false, false)
        case .installed(let nodeFlag, let hostFlag):
            (directory, node, realHostHome) = (nil, nodeFlag, hostFlag)
        case .directory(let url), .temporary(let url):
            (directory, node, realHostHome) = (url, false, false)
        }
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(directory?.path, forKey: .dataDirectory)
        try fields.encode(true, forKey: .startBroker)
        try fields.encode(directory == nil && UpdatesDomain.startForInstalledApp, forKey: .updates)
        try fields.encode(node, forKey: .node)
        try fields.encode(realHostHome, forKey: .realHostHome)
    }
}
