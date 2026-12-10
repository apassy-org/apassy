import CryptoKit
import Foundation
import Testing
@testable import ApassyCompanionKit

@Suite("Experimental ML-DSA owner approval codec; software fixtures only")
struct OwnerApprovalV2Tests {
    @Test
    func proofRequiresPostQuantumSignatureAndExactContext() throws {
        guard #available(macOS 26.0, iOS 26.0, watchOS 26.0, *) else { return }
        let key = try MLDSA65.PrivateKey()
        let publicKey = key.publicKey.rawRepresentation
        func context(account: String = "account", role: OwnerApprovalV2.Role = .phone,
                     purpose: OwnerApprovalV2.Purpose = .accessAllow,
                     epoch: UInt64 = 1, message: Data = Data("request 81; allow once".utf8)) throws -> OwnerApprovalV2.Context {
            try .init(account: account, team: "team", vault: "vault", device: "device",
                      role: role, purpose: purpose, epoch: epoch, expires: 100, preparedMessage: message)
        }
        let expected = try context()
        let signature = try key.signature(for: expected.transcript(publicKey: publicKey))
        let proof = try OwnerApprovalV2.proof(signature: signature)
        try OwnerApprovalV2.verify(proof, publicKey: publicKey, expected: expected, now: 99)
        for changed in [try context(account: "other"), try context(role: .watch),
                        try context(purpose: .question), try context(epoch: 2),
                        try context(message: Data("request 82; allow once".utf8))] {
            #expect(throws: OwnerApprovalV2.Failure.invalidProof) {
                try OwnerApprovalV2.verify(proof, publicKey: publicKey, expected: changed, now: 99)
            }
        }
        #expect(throws: OwnerApprovalV2.Failure.expired) {
            try OwnerApprovalV2.verify(proof, publicKey: publicKey, expected: expected, now: 100)
        }
        #expect(throws: OwnerApprovalV2.Failure.invalidProof) {
            try OwnerApprovalV2.verify(Data(repeating: 0, count: 72), publicKey: publicKey, expected: expected, now: 99)
        }
        #expect(throws: OwnerApprovalV2.Failure.invalidProof) {
            try OwnerApprovalV2.verify(proof + Data([0]), publicKey: publicKey, expected: expected, now: 99)
        }
        #expect(throws: OwnerApprovalV2.Failure.invalidContext) {
            try context(role: .watch, purpose: .question)
        }
        let otherKey = try MLDSA65.PrivateKey().publicKey.rawRepresentation
        #expect(throws: OwnerApprovalV2.Failure.invalidProof) {
            try OwnerApprovalV2.verify(proof, publicKey: otherKey, expected: expected, now: 99)
        }
    }
}
