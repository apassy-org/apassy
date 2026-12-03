// Explicit software-only synthetic fixture. Never used by a production signing provider.
import ApassyCompanionKit
import CryptoKit
import Foundation

@available(macOS 26.0, iOS 26.0, watchOS 26.0, *)
enum OwnerApprovalFixture {
    static func emit() throws {
        let key = try MLDSA65.PrivateKey()
        let publicKey = key.publicKey.rawRepresentation
        let message = Data("synthetic access Allow once prepared bytes: request 81; qid fixture".utf8)
        let expected = try OwnerApprovalV2.Context(
            account: "fixture-account", team: "fixture-team", vault: "fixture-vault",
            device: "fixture-device", role: .phone, purpose: .accessAllow,
            epoch: 1, expires: 2_000_000_000, preparedMessage: message)
        let transcript = try expected.transcript(publicKey: publicKey)
        let proof = try OwnerApprovalV2.proof(signature: key.signature(for: transcript))
        try OwnerApprovalV2.verify(proof, publicKey: publicKey, expected: expected, now: 1_999_999_999)
        var data = ["public_key": publicKey, "prepared_message": message,
                    "transcript": transcript, "proof": proof]
        for (prefix, purpose, choice) in [("question", OwnerApprovalV2.Purpose.question, "approve_once"),
                                          ("connect", OwnerApprovalV2.Purpose.connectAllow, "allow_connect")] {
            let canonical = ["apassy-question-answer-v1", "fixture-device", "fixture-team", "fixture-qid",
                             choice, String(repeating: "a", count: 64), "1999999939"].joined(separator: "\n")
            let bytes = Data(canonical.utf8)
            let expected = try OwnerApprovalV2.Context(account: "fixture-account", team: "fixture-team",
                vault: "fixture-vault", device: "fixture-device", role: .phone, purpose: purpose,
                epoch: 1, expires: 2_000_000_000, preparedMessage: bytes)
            let transcript = try expected.transcript(publicKey: publicKey)
            data[prefix + "_message"] = bytes
            data[prefix + "_transcript"] = transcript
            data[prefix + "_proof"] = try OwnerApprovalV2.proof(signature: key.signature(for: transcript))
        }
        let row = data.mapValues { $0.base64EncodedString() }
        let json = try JSONSerialization.data(withJSONObject: row, options: [.sortedKeys])
        FileHandle.standardOutput.write(json + Data([10]))
    }
}
