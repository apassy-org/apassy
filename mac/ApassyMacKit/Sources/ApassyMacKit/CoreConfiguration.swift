import Foundation

public enum CoreConfiguration: Encodable {
    case standard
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
        if !debug && release == "swiftui" { return .standard }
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
    }

    public func encode(to encoder: any Encoder) throws {
        let directory: URL?
        switch self {
        case .standard: directory = nil
        case .directory(let url), .temporary(let url): directory = url
        }
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(directory?.path, forKey: .dataDirectory)
        try fields.encode(true, forKey: .startBroker)
        try fields.encode(false, forKey: .updates)
    }
}
