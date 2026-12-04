import Foundation
import Testing
@testable import ApassyMacKit

@Test func readsSharingContractFixtures() throws {
    let path = (0..<5).reduce(URL(fileURLWithPath: #filePath)) { url, _ in
        url.deletingLastPathComponent()
    }.appending(path: "docs/contracts/mac-core-v1/fixtures/sharing.json")
    let cases = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: [String: Any]])
    #expect(cases.count == 16)

    for (name, fixture) in cases {
        let response = try #require(fixture["response"])
        let data = try JSONSerialization.data(withJSONObject: response)
        func result<T: Decodable>(_ type: T.Type) throws -> T {
            let envelope = try JSONDecoder().decode(CoreEnvelope<T>.self, from: data)
            #expect(envelope.ok)
            return try #require(envelope.result)
        }
        switch name {
        case "folders":
            let tree = try result(FolderTree.self)
            #expect(tree.maxDepth == 4)
            #expect(tree.maxNameBytes == 64)
            #expect(tree.folders.first?.link == true)
        case "folder_create": #expect(try result(FolderCreated.self).uuid == "f1")
        case "folder_delete": #expect(try result(FolderDeleted.self).moved == 3)
        case "folder_rename", "folder_move", "folder_undo", "link_cancel":
            _ = try result(EmptyResult.self)
        case "item_folders": #expect(try result(ItemFolders.self).folders.first?.path == ["Work", "Billing"])
        case "folder_items_change": #expect(try result(FolderChanges.self).undo == 3)
        case "links":
            let links = try result(LinksSnapshot.self)
            #expect(links.account == .open)
            #expect(links.connect?.live == 3)
            #expect(links.links.first?.root.kind == .folder)
            #expect(links.links.first?.addresses == ["ada@example.com"])
            #expect(links.unknown.first?.addresses == 1)
        case "links_refresh": #expect(try result(LinksRefresh.self).state == .checking)
        case "link_create", "link_retry", "link_revoke", "link_attempt":
            let attempt = try result(LinkAttempt.self)
            #expect(attempt.attempt == 4)
            #expect(attempt.action == (name == "link_revoke" ? .revoke : .create))
            #expect(attempt.link == (name == "link_attempt" ? "l1" : nil))
            #expect(!attempt.retry)
        case "link_copy": #expect(try result(LinkCopied.self).clearIn == 120)
        default: Issue.record("Unknown sharing fixture: \(name)")
        }
    }

    let create = try #require(cases["link_create"]?["request"] as? [String: Any])
    let target = try #require(create["target"] as? [String: Any])
    #expect(
        try JSONDecoder().decode(LinkTarget.self, from: JSONSerialization.data(withJSONObject: target)) == .item(12)
    )
    let changes = try #require(cases["folder_items_change"]?["request"] as? [String: Any])
    let expected = try #require(changes["changes"] as? NSArray)
    let encoded = try JSONEncoder().encode([FolderChange.move(id: 12, from: "f1", to: "f2")])
    #expect(try JSONSerialization.jsonObject(with: encoded) as? NSArray == expected)
}
