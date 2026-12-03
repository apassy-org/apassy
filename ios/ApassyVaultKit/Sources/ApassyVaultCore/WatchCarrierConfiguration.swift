import ApassyVaultKit
import Foundation

/// Trusted installer configuration, never learned from a network response or QR.
/// The carrier gateway connects to exactly the operator's configured TLS endpoint;
/// the logical target origin/pin must match that endpoint's independently trusted identity.
public struct WatchCarrierConfiguration: Codable, Equatable, Sendable {
    public let carrierOrigin: String
    public let carrierLeafSHA256: String
    public let targetOrigin: String
    public let targetLeafSHA256: String
    enum CodingKeys: String, CodingKey {
        case carrierOrigin = "carrier_origin", carrierLeafSHA256 = "carrier_leaf_sha256"
        case targetOrigin = "target_origin", targetLeafSHA256 = "target_leaf_sha256"
    }

    public init(carrierOrigin: String, carrierLeafSHA256: String, targetOrigin: String, targetLeafSHA256: String) throws {
        self.carrierOrigin = carrierOrigin; self.carrierLeafSHA256 = carrierLeafSHA256
        self.targetOrigin = targetOrigin; self.targetLeafSHA256 = targetLeafSHA256
        try validate()
    }

    func validate() throws {
        for origin in [carrierOrigin, targetOrigin] {
            guard let url = URLComponents(string: origin), url.scheme == "https",
                let host = url.host, !host.isEmpty, host == host.lowercased(),
                url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
                url.percentEncodedPath.isEmpty, url.port.map({ (1...65535).contains($0) && $0 != 443 }) ?? true,
                url.string == origin else { throw CarrierFailure.invalid }
        }
        for pin in [carrierLeafSHA256, targetLeafSHA256] {
            guard let bytes = Base64URL.decode(pin), bytes.count == 32,
                Base64URL.encode(bytes) == pin else { throw CarrierFailure.invalid }
        }
    }

    static func bundled() throws -> Self? {
        guard let url = Bundle.main.url(forResource: "ApassyWatchCarrier", withExtension: "json") else { return nil }
        let data = try Data(contentsOf: url)
        guard data.count <= 4096 else { throw CarrierFailure.invalid }
        let config = try JSONDecoder().decode(Self.self, from: data)
        try config.validate()
        return config
    }
}

enum CarrierFailure: Error, Equatable, Sendable { case invalid, transport, cancelled, expired }
