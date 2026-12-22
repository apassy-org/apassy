import Foundation
import Testing
@testable import ApassyMacKit

/// Reads the fixture that the Rust side writes against (`src/vault/transfer/wire_tests.rs`).
struct VaultTransferWireTests {
    private struct Fixture: Codable, Equatable {
        let previews: [VaultTransferPreview]
        let outcomes: [VaultTransferOutcome]
        let failures: [VaultTransferFailure]
    }

    private func fixture() throws -> Fixture {
        let root = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
            url.deletingLastPathComponent()
        }
        let file = root.appending(path: "tests/fixtures/vault-transfer/wire.json")
        return try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: file))
    }

    private func decode<T: Decodable>(_ type: T.Type, _ json: String) throws -> T {
        try JSONDecoder().decode(type, from: Data(json.utf8))
    }

    @Test func readsThePreviews() throws {
        let previews = try fixture().previews
        try #require(previews.count == 2)
        let full = previews[0]
        #expect(full.digest == String(repeating: "ab", count: 32))
        #expect(full.itemID == 7)
        #expect(full.title == "Mail")
        #expect(full.kind == .login)
        #expect(full.revision == 3)
        #expect(full.fields.map(\.name) == ["username", "password"])
        #expect(full.fields.map(\.secret) == [false, true])
        #expect(full.hasPasskey)
        #expect(!full.archived)
        #expect(full.alwaysAsk)
        #expect(full.folder == "f0f0")
        #expect(full.folderPath == ["Work", "Servers"])
        #expect(full.access.gains.map(\.access) == [.readsVault, .mayJoin, .bouncerDecides, .alwaysAsk])
        #expect(full.access.gains.map(\.id) == ["acc-1", "acc-2", "4", "5"])
        #expect(full.access.keeps.map(\.kind) == [.device])
        #expect(full.access.loses.map(\.kind) == [.approvalDevice, .agent])
        #expect(full.access.loses.map(\.access) == [.answersRequests, .archived])
        #expect(full.warnings == [
            .sameTitle(count: 2),
            .folderLink(name: "Handover", expiresAt: 1_800_000_000),
            .sharesEnd(vaults: ["Family"]),
            .previousValueLost(field: "password"),
        ])
        #expect(!full.finishesEarlier)

        #expect(previews[1].kind == .apiKey)
        #expect(previews[1].folder == nil)
        #expect(previews[1].finishesEarlier)
    }

    @Test func readsTheOutcomes() throws {
        let outcomes = try fixture().outcomes
        #expect(outcomes.map(\.state) == [.moved, .sourceRemains])
        #expect(outcomes.allSatisfy { $0.itemID == 12 && $0.uuid == "0123456789abcdef0123456789abcdef" })
    }

    @Test func readsTheFailures() throws {
        let failures = try fixture().failures
        #expect(failures.map(\.reason) == [
            .locked(.source),
            .locked(.destination),
            .sameVault,
            .folderGone,
            .audience(.destination),
            .refused([
                .unsupportedRecord, .unreadablePasskey, .mirror, .memberKey, .hasMemberKeys,
                .needsReview, .conflictCopy, .hasConflictCopies, .publicLinks(names: ["Handover"]),
                .variableTaken(name: "MAIL_PASSWORD"), .passkeyTaken(title: "Old mail"), .copyDiffers,
                .filesFull,
            ]),
            .changed,
            .unconfirmed,
            .vault(.busy),
        ])
        #expect(failures.filter(\.mayHaveChangedVaults).map(\.reason) == [.unconfirmed])
    }

    @Test func writesWhatItReads() throws {
        let value = try fixture()
        let data = try JSONEncoder().encode(value)
        #expect(try JSONDecoder().decode(Fixture.self, from: data) == value)
    }

    @Test func refusesAPreviewThatItCannotDescribe() {
        #expect(throws: DecodingError.self) {
            try decode(VaultTransferPreview.Warning.self, #"{"code":"new_warning"}"#)
        }
        #expect(throws: DecodingError.self) {
            try decode(
                VaultTransferPreview.Party.self,
                #"{"kind":"agent","id":"1","name":"Builder","access":"new_access"}"#
            )
        }
        #expect(throws: DecodingError.self) {
            try decode(VaultTransferOutcome.self, #"{"state":"new_state","item_id":1,"uuid":"a"}"#)
        }
    }

    @Test func keepsAFailureThatItDoesNotKnow() throws {
        let failure = try decode(VaultTransferFailure.self, #"{"code":"new_code","message":"text"}"#)
        #expect(failure.reason == .unknown(code: "new_code"))
        #expect(failure.mayHaveChangedVaults)
        let refusal = try decode(VaultTransferFailure.Refusal.self, #"{"code":"new_refusal"}"#)
        #expect(refusal == .unknown(code: "new_refusal"))
        let vault = try decode(
            VaultTransferFailure.self, #"{"code":"vault","vault_error":"new_error","message":"text"}"#
        )
        #expect(vault.reason == .vault(.unknown))
    }
}
