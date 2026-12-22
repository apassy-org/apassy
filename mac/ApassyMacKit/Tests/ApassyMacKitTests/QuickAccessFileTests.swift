import Foundation
import Testing
@testable import ApassyMacKit

// Quick Access copies one secret without a choice of the field. All values are synthetic.

@MainActor
@Test(arguments: [
    ["file_data", "x_46696c65206e616d65"],
    // Another secret, also one before the contents, is not copied in their place.
    ["other_secret", "file_data"],
])
func quickAccessNeverCopiesAFile(secrets: [String]) async {
    let model = await quickAccess(service: "File", secrets: secrets)
    defer { model.stop() }

    await model.copyPrimary()

    #expect(model.state == .failed(.notOffered))
    // No copy started, so the owner check did not either.
    #expect(model.itemEdit.status == .idle)
    #expect(model.itemEdit.ownerCheck == nil)
    #expect(model.results.count == 1)
}

@MainActor
@Test(arguments: [
    ("", ["file_data"], "file_data"),
    ("Files", ["file_data"], "file_data"),
    ("File", ["value"], "value"),
])
func quickAccessStillCopiesAFreeCredential(service: String, secrets: [String], field: String) async {
    let model = await quickAccess(service: service, secrets: secrets)
    defer { model.stop() }

    await model.copyPrimary()

    // The fake core answers a copy with the name of the requested field.
    #expect(model.state == .failed(.internal(field)))
}

@MainActor
@Test func quickAccessDoesNotCopyACredentialThatChanged() async {
    let model = await quickAccess(service: "", secrets: ["value"], currentRevision: 2)
    defer { model.stop() }

    await model.copyPrimary()

    #expect(model.state == .failed(.changed))
    #expect(model.itemEdit.status == .idle)
}

@MainActor
@Test func quickAccessOffersNoCopyForAFileOfTheCore() async {
    let model = await quickAccess(service: "File", secrets: ["file_data"], copyLabel: nil)
    defer { model.stop() }
    #expect(model.activeResult?.id == 1)
    #expect(model.activeResult?.copyLabel == nil)

    await model.copyPrimary()

    #expect(model.state == .failed(.notOffered))
    #expect(model.itemEdit.status == .idle)
    // The result stays, so the file can still open in the app.
    #expect(model.activeResult?.id == 1)
}

@Test(arguments: [nil, "Copy Secret"] as [String?])
func quickResultKeepsTheShapeOfItsCopyLabel(label: String?) throws {
    let entry = label.map { #","copy_label":"\#($0)""# } ?? ""
    let json = #"{"id":1,"name":"Synthetic","kind":"custom","variable":null,"username":null,"#
        + #""production":false,"revision":1\#(entry)}"#
    let result = try JSONDecoder().decode(QuickResult.self, from: Data(json.utf8))
    #expect(result.copyLabel == label)
    let object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(result))
    let fields = try #require(object as? [String: Any])
    #expect(fields.keys.contains("copy_label") == (label != nil))
}

/// Quick Access with one result of the kind Other, at revision 1.
@MainActor
private func quickAccess(
    service: String, secrets: [String], currentRevision: UInt64 = 1, copyLabel: String? = "Copy Secret"
) async -> QuickAccessModel {
    let transport = FakeTransport(state: .unlocked)
    await transport.register(op: "quick_search") { fake, _ in
        try fake.success(QuickSearch(vault: "Personal", session: "synthetic-session", results: [
            QuickResult(
                id: 1, name: "Synthetic", kind: .custom, variable: nil, username: nil, production: false,
                revision: 1, copyLabel: copyLabel
            ),
        ]))
    }
    await transport.register(op: "item") { fake, _ in
        try fake.success(ItemDetails(
            id: 1, name: "Synthetic", kind: .custom, service: service, project: "", notes: "", username: "",
            website: "", host: "", revision: currentRevision, archived: false,
            secretFields: secrets.map { SecretField(name: $0, label: $0) }, details: []
        ))
    }
    await transport.register(op: "item_actions") { fake, _ in
        try fake.success(ItemActions(
            id: 1, revision: currentRevision, production: false, archived: false, copyable: secrets, codes: [],
            clipboard: true, clipboardNote: nil, alwaysAsk: false, answers: [], review: nil
        ))
    }
    await transport.register(op: "item_copy") { fake, data in
        struct Copy: Decodable { let field: String }
        return try fake.failure("unsupported_field", JSONDecoder().decode(Copy.self, from: data).field)
    }
    let model = QuickAccessModel(core: MacCore(transport: transport))
    model.start()
    model.open()
    await model.searchTask?.value
    return model
}
