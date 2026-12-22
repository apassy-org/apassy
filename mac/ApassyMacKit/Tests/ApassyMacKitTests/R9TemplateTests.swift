import Foundation
import Testing
@testable import ApassyMacKit

/// The storage format: marker, main field, and labels. `*` is hidden and `!` is required. The Mac and
/// the iPhone have the same text in this test. A change breaks the items that are in vaults already.
private let schema = [
    "card|Payment card|card_number|Issuer,Network,Expiry,Cardholder*,Security code*,PIN*,Billing address*",
    "bank|Bank account|account_number|Bank,Currency,Account holder*,Routing number or sort code*,SWIFT/BIC*",
    "note|Secure note|note|",
    "file|File|file_data|File name*!,Format,Size",
    "identity|Identity document|document_number|Document type!,Full name*,Date of birth*,Issuing country,Expires",
    "wifi|Wi-Fi|wifi_password|Network name!,Security",
]

/// A synthetic card as both apps store it. `*` is a secret field.
private let storedCard = [
    "service=Payment card", "card_number*=4111111111111111", "Issuer=Example Bank", "Network=Visa",
    "Expiry=2028-09", "Cardholder*=Synthetic Owner", "Security code*=123", "Region=Synthetic",
]

private func schemaLines() -> [String] {
    R9Template.allCases.map { template in
        let fields = template.fields.map { $0.label + ($0.hidden ? "*" : "") + ($0.required ? "!" : "") }
        return [template.rawValue, template.marker, template.mainName, fields.joined(separator: ",")].joined(separator: "|")
    }
}

/// The fields that `item_create` stores for a request, in the order of the core.
private func storedFields(_ input: ItemEditorDraft.Submission) throws -> [String] {
    let request = try ItemRequest(op: "item_create", draft: input.draft)
        .bytes(secrets: input.secrets, detailSecrets: input.details)
    let data = try request.consume { Data($0.dropLast()) }
    let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
    let text = { (hex: String) in
        let digits = Array(hex)
        let bytes = stride(from: 0, to: digits.count, by: 2).compactMap { UInt8(String(digits[$0...($0 + 1)]), radix: 16) }
        return String(decoding: bytes, as: UTF8.self)
    }
    let secrets = object["secrets"] as? [String: String] ?? [:]
    let hidden = object["detail_secrets"] as? [Any] ?? []
    var fields = ["service=\(input.draft.service)"]
    fields.append("\(input.draft.fieldName)*=" + (secrets["custom_value"].map(text) ?? "kept"))
    for (index, detail) in input.draft.details.enumerated() {
        guard detail.hidden else { fields.append("\(detail.label)=\(detail.value)"); continue }
        #expect(detail.value.isEmpty)
        let typed = (hidden[index] as? String).map(text)
        fields.append("\(detail.label)*=" + (typed ?? "kept \(detail.stored ?? "nothing")"))
    }
    return fields
}

private func form(_ draft: ItemDraft) -> ItemForm {
    ItemForm(
        id: 1, revision: 1, draft: draft,
        secrets: .init(token: false, password: false, privateKey: false, keyPassphrase: false, customValue: true),
        environment: .development
    )
}

private func storedDraft(_ template: R9Template, _ details: [ItemDraftDetail]) -> ItemDraft {
    var draft = ItemDraft()
    draft.kind = .custom
    draft.name = "Synthetic"
    draft.service = template.marker
    draft.fieldName = template.mainName
    draft.details = details
    return draft
}

private func fill(_ label: String, _ value: String, in editor: inout ItemEditorDraft) {
    editor.template?.values[label] = value
}

@Test func theSchemaIsTheStorageFormat() {
    #expect(schemaLines() == schema)
    for template in R9Template.allCases {
        #expect(template.main.hidden && template.main.required)
        #expect(template.fields.count <= R9Template.maxDetails)
        #expect(Set(template.fields.map { $0.label.lowercased() }).count == template.fields.count)
        for field in template.fields {
            let label = field.label.lowercased()
            #expect(field.label.utf8.count <= R9Template.maxLabelBytes)
            // The core gives these labels another meaning.
            #expect(!["website", "url", "otp", "totp", "one-time", "one time"].contains { label.hasPrefix($0) })
        }
    }
    #expect(R9Template.allCases.filter { !$0.asksEveryTime } == [.wifi])
    #expect(Set(R9TemplateFilter.allCases.flatMap(\.types)) == Set(R9TemplateType.allCases))
}

@Test func aFreeItemKeepsItsOwnForm() {
    #expect(R9Template.inList(isCustom: true, service: "Wi-Fi") == .wifi)
    #expect(R9Template.inList(isCustom: false, service: "Wi-Fi") == nil)
    #expect(R9Template.inList(isCustom: true, service: "wi-fi router") == nil)
    #expect(R9Template.inDetails(isCustom: true, service: "Secure note", mainName: "note") == .note)
    // An imported note has the field but no marker, and a free item can have another field.
    #expect(R9Template.inDetails(isCustom: true, service: "", mainName: "note") == nil)
    #expect(R9Template.inDetails(isCustom: true, service: "Secure note", mainName: "secret") == nil)
}

@Test func valuesHaveOneStoredForm() throws {
    let card = R9Template.card
    let expiry = try #require(card.fields.first { $0.format == .month })
    for typed in ["09/28", "9/2028", "0928", "2028-09", " 09 / 28 "] {
        #expect(try expiry.normalized(typed) == "2028-09")
    }
    #expect(expiry.display("2028-09") == "09/28")
    for wrong in ["13/28", "09", "09/028", "next year", "+9/28"] {
        #expect(throws: R9TemplateError.self) { try expiry.normalized(wrong) }
    }
    #expect(try card.main.normalized("4111 1111-1111 1111") == "4111111111111111")
    #expect(throws: R9TemplateError.self) { try card.main.normalized("4111x") }
    let end = try #require(R9Template.identity.fields.last)
    #expect(try end.normalized("2032/2/29") == "2032-02-29")
    #expect(try end.normalized("Never") == "Never")
    #expect(throws: R9TemplateError.self) { try end.normalized("2031-02-29") }
    // A note and a Wi-Fi password stay as they were typed.
    #expect(try R9Template.note.main.normalized(" a\n b ") == " a\n b ")
    #expect(throws: R9TemplateError.self) {
        try R9Template.note.main.normalized(String(repeating: "a", count: R9Template.maxValueBytes + 1))
    }
}

@Test func expiryTellsNoDateFromNoEnd() throws {
    let day = { (text: String) in try #require(R9TemplateDate.date(text)) }
    #expect(R9TemplateExpiry(nil) == .missing)
    #expect(R9TemplateExpiry("someday") == .missing)
    #expect(R9TemplateExpiry("Never") == .never)
    // A card is valid to the end of its month.
    #expect(R9TemplateExpiry("2028-09", now: try day("2028-09-30")) == .soon)
    #expect(R9TemplateExpiry("2028-09", now: try day("2028-10-01")) == .expired)
    #expect(R9TemplateExpiry("2028-09", now: try day("2027-10-01")) == .valid)
    #expect(R9TemplateExpiry("2031-06-21", now: try day("2031-06-21")) == .soon)
    #expect(R9TemplateExpiry("2031-06-21", now: try day("2031-06-22")) == .expired)
}

@Test func aFileKeepsItsBytesAndItsLimit() throws {
    #expect(R9TemplateFile.maxBytes == 2_097_152)
    #expect(R9TemplateFile.maxEncodedBytes == 2_796_204)
    #expect(R9TemplateFile.maxVaultEncodedBytes == 25_165_824)
    // The Base64 of these bytes has both characters that are not letters or digits.
    let contents = Data(repeating: 0xfb, count: R9TemplateFile.maxBytes - 1) + [0x3f]
    let file = try R9TemplateFile(name: "synthetic.pdf", contents: contents)
    #expect(file.encoded.utf8.count == R9TemplateFile.maxEncodedBytes)
    #expect(file.format == "PDF")
    #expect(R9TemplateFile.byteCount(file.size) == contents.count)
    #expect(try R9TemplateFile(name: file.name, encoded: file.encoded) == file)
    #expect(throws: R9TemplateError.self) { try R9TemplateFile(name: "a", contents: contents + [0]) }
    #expect(throws: R9TemplateError.self) { try R9TemplateFile(name: "a", contents: Data()) }
    #expect(throws: R9TemplateError.self) { try R9TemplateFile(name: "a", encoded: "not base64!") }
    // A merge can bring a stored text of any length.
    let long = String(repeating: "A", count: R9TemplateFile.maxEncodedBytes + 4)
    #expect(throws: R9TemplateError.self) { try R9TemplateFile(name: "a", encoded: long) }
    // The name can come from another member of a shared vault.
    #expect(try R9TemplateFile(name: "../../.ssh/config", contents: Data([1])).name == "config")
    #expect(try R9TemplateFile(name: "..", contents: Data([1])).name == "File")

    let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appending(path: "synthetic.pdf")
    try contents.write(to: place)
    #expect(try R9TemplateFile.read(place) == file)
    try (contents + [0]).write(to: place)
    #expect(throws: R9TemplateError.self) { try R9TemplateFile.read(place) }
    #expect(throws: R9TemplateError.self) { try R9TemplateFile.read(folder) }
}

@Test func onlyTheContentsOfAFileCanBeLong() throws {
    #expect(R9Template.maxValueBytes == 65_536)
    let main = R9Template.file.main
    let encoded = Data(repeating: 1, count: R9TemplateFile.maxBytes).base64EncodedString()
    #expect(try main.normalized(encoded) == encoded)
    #expect(try main.normalized("aGk=") == "aGk=")
    #expect(try main.normalized("").isEmpty)
    // One byte over the limit has the same Base64 length, without padding.
    #expect(throws: R9TemplateError.self) {
        try main.normalized(String(repeating: "A", count: R9TemplateFile.maxEncodedBytes))
    }
    // No padding, too much of it, bits after the last byte, spaces, line breaks, and other alphabets.
    for wrong in ["aGk", "a===", "====", "aGl=", "aR==", "aGk=\n", " aGk=", "aG k", "aG-_", "aG=k", "żó"] {
        #expect(throws: R9TemplateError.self) { try main.normalized(wrong) }
    }

    // The same text is too long for each other field, also for the details of a file.
    let edge = String(repeating: "A", count: R9Template.maxValueBytes)
    let others = R9Template.allCases.filter { $0 != .file }.map(\.main) + R9Template.allCases.flatMap(\.fields)
    for field in others {
        #expect(throws: R9TemplateError.self) { try field.normalized(edge + "AAAA") }
    }
    #expect(try R9Template.note.main.normalized(edge) == edge)
    #expect(try R9Template.file.fields[0].normalized(edge) == edge)
}

@Test func aCardHasOneStoredFormAndARefusedSaveLosesNothing() throws {
    var editor = ItemEditorDraft(.template(.card))
    #expect(!editor.canSave)
    editor.draft.name = "Travel card"
    editor.main = "4111 1111 1111 1111"
    fill("Issuer", " Example Bank ", in: &editor)
    fill("Network", "Visa", in: &editor)
    fill("Expiry", "09/28", in: &editor)
    fill("Cardholder", "Synthetic Owner", in: &editor)
    fill("Security code", "123", in: &editor)
    editor.details.append(.init(draft: ItemDraftDetail(label: "Region", value: "Synthetic")))
    #expect(editor.canSave)
    #expect(try storedFields(editor.submission()) == storedCard)
    // The core can refuse the first request: the second one has the same values.
    #expect(try storedFields(editor.submission()) == storedCard)

    // The readable part of the request has no protected value.
    let draft = try JSONEncoder().encode(editor.submission().draft)
    let readable = String(decoding: draft, as: UTF8.self)
    for secret in ["4111", "Synthetic Owner", "123"] { #expect(!readable.contains(secret)) }

    editor.wipeInputs()
    #expect(editor.main.isEmpty)
    #expect(editor.template?.values["Security code"] == nil)
    #expect(editor.template?.values["Issuer"] == " Example Bank ")
}

@Test func aProblemStopsTheSaveAndNamesTheField() {
    var editor = ItemEditorDraft(.template(.identity))
    editor.draft.name = "Passport"
    fill("Document type", "Passport", in: &editor)
    #expect(editor.problems == ["Enter the passport number."])
    editor.main = "SYN123"
    fill("Date of birth", "yesterday", in: &editor)
    #expect(editor.problems.count == 1)
    #expect(throws: R9TemplateError.self) { try editor.submission() }
    fill("Date of birth", "1990-01-31", in: &editor)
    editor.details.append(.init(draft: ItemDraftDetail(label: "full name", value: "x")))
    #expect(editor.problems.isEmpty)
    fill("Full name", "Synthetic Owner", in: &editor)
    #expect(editor.problems.count == 1)
}

@Test func anEditKeepsHiddenValuesAndUnknownFields() throws {
    let holder = R9TemplateTests.name("Cardholder"), code = R9TemplateTests.name("Security code")
    let extra = R9TemplateTests.name("Phone PIN")
    var editor = ItemEditorDraft(form(storedDraft(.card, [
        ItemDraftDetail(label: "Expiry", value: "someday"),
        ItemDraftDetail(label: "Cardholder", hidden: true, stored: holder),
        ItemDraftDetail(label: "Security code", hidden: true, stored: code),
        ItemDraftDetail(label: "Phone PIN", hidden: true, stored: extra),
        ItemDraftDetail(label: "Branch", value: "Synthetic"),
    ])))
    #expect(editor.type == .template(.card))
    #expect(editor.details.map(\.draft.label) == ["Phone PIN", "Branch"])
    #expect(editor.canSave)
    // A text that is not a date came from an older app. It stays until the owner changes it.
    #expect(try storedFields(editor.submission()) == [
        "service=Payment card", "card_number*=kept", "Expiry=someday", "Cardholder*=kept \(holder)",
        "Security code*=kept \(code)", "Phone PIN*=kept \(extra)", "Branch=Synthetic",
    ])

    let field = try #require(editor.template?.fields.first { $0.label == "Security code" })
    editor.template?.remove(field)
    editor.main = "5500000000000004"
    let fields = try storedFields(editor.submission())
    #expect(fields[1] == "card_number*=5500000000000004")
    #expect(!fields.contains { $0.hasPrefix("Security code") })
}

@Test func anEditNeverChangesHowAValueIsProtected() throws {
    let bank = R9TemplateTests.name("Bank")
    let editor = ItemEditorDraft(form(storedDraft(.bank, [
        ItemDraftDetail(label: "Bank", hidden: true, stored: bank),
        ItemDraftDetail(label: "Account holder", value: "Synthetic Owner"),
    ])))
    // Both stay custom details, and the form has no second field with the same name.
    #expect(editor.details.map(\.draft.label) == ["Bank", "Account holder"])
    #expect(editor.template?.fields.map(\.label) == ["Currency", "Routing number or sort code", "SWIFT/BIC"])
    #expect(try storedFields(editor.submission()).dropFirst(2) == ["Bank*=kept \(bank)", "Account holder=Synthetic Owner"])
}

@Test func aFreeItemIsEditedAsBefore() {
    var draft = storedDraft(.note, [ItemDraftDetail(label: "Region", value: "Synthetic")])
    draft.service = "Example"
    let editor = ItemEditorDraft(form(draft))
    #expect(editor.type == .other)
    #expect(editor.template == nil)
    #expect(editor.details.count == 1)
    #expect(editor.problems.isEmpty)
}

@Test func aLoadedNoteStaysStoredUntilItChanges() throws {
    var editor = ItemEditorDraft(form(storedDraft(.note, [])))
    editor.load(main: "synthetic note")
    #expect(editor.showsLoadedMain)
    #expect(try storedFields(editor.submission()) == ["service=Secure note", "note*=kept"])
    editor.hideLoadedMain()
    #expect(editor.main.isEmpty)

    editor.load(main: "synthetic note")
    editor.main += " and more"
    editor.hideLoadedMain()
    #expect(try storedFields(editor.submission()) == ["service=Secure note", "note*=synthetic note and more"])
}

@Test func aNewFileReplacesTheStoredOne() throws {
    let name = R9TemplateTests.name(R9TemplateFile.nameLabel)
    var editor = ItemEditorDraft(form(storedDraft(.file, [
        ItemDraftDetail(label: "File name", hidden: true, stored: name),
        ItemDraftDetail(label: "Format", value: "PDF"),
        ItemDraftDetail(label: "Size", value: "3 bytes"),
    ])))
    #expect(editor.canSave)
    editor.attach(try R9TemplateFile(name: "synthetic.txt", contents: Data("hi".utf8)))
    #expect(try storedFields(editor.submission()) == [
        "service=File", "file_data*=aGk=", "File name*=synthetic.txt", "Format=TXT", "Size=2 bytes",
    ])
}

@MainActor
@Test func aLargeFileGoesToTheCore() throws {
    var editor = ItemEditorDraft(.template(.file))
    editor.draft.name = "Synthetic scan"
    let invalid = ItemEditFailure(code: "invalid_input", message: "Synthetic refusal.")
    #expect(editor.refusal(invalid) == "Synthetic refusal.")
    let contents = Data(repeating: 7, count: R9TemplateFile.maxBytes)
    editor.attach(try R9TemplateFile(name: "synthetic.bin", contents: contents))
    #expect(editor.canSave)
    #expect(try editor.submission().secrets[.customValue]?.count == R9TemplateFile.maxEncodedBytes)
    // The core gives no reason when the files of the vault are over their limit together.
    #expect(editor.refusal(invalid).contains(R9TemplateFile.refusedHelp))
    #expect(editor.refusal(ItemEditFailure(code: "locked", message: "Locked.")) == "Locked.")

    // The check of the attached file does not cover another text.
    editor.main = "not base64!"
    #expect(!editor.canSave)
    editor.wipeInputs()
    #expect(editor.main.isEmpty)
    #expect(editor.template?.attached == nil)
}

@MainActor
@Test func aNewNoteAsksTheOwnerForEachUse() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let model = ItemEditModel(core: core)
    var editor = ItemEditorDraft(.template(.note))
    editor.draft.name = "Home handover"
    editor.main = "synthetic note"
    let input = try editor.submission()
    let saved = try await model.save(input.draft, secrets: input.secrets, detailSecrets: input.details)
    // The create itself turns the setting on. No second request follows.
    #expect(try await core.itemActions(id: saved.id).alwaysAsk)
    let item = try await core.item(id: saved.id)
    #expect(R9TemplateType(item) == .template(.note))
}

@MainActor
@Test func onlyANewStructuredItemStartsWithAlwaysAsk() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let model = ItemEditModel(core: core)
    for template in R9Template.allCases {
        let saved = try await model.save(storedDraft(template, []), secrets: [:], detailSecrets: [])
        #expect(try await core.itemActions(id: saved.id).alwaysAsk == template.asksEveryTime)
    }

    // The marker or the main field alone decides nothing.
    var otherField = storedDraft(.note, [])
    otherField.fieldName = "secret"
    var otherService = storedDraft(.note, [])
    otherService.service = "Example"
    for draft in [otherField, otherService] {
        let saved = try await model.save(draft, secrets: [:], detailSecrets: [])
        #expect(try await !core.itemActions(id: saved.id).alwaysAsk)
        // An edit keeps the stored setting, also when the item becomes a structured one.
        let original = try await model.form(id: saved.id)
        _ = try await model.save(storedDraft(.note, []), original: original, secrets: [:], detailSecrets: [])
        #expect(try await !core.itemActions(id: saved.id).alwaysAsk)
    }
}

private enum R9TemplateTests {
    static func name(_ label: String) -> String {
        "x_" + label.utf8.map { String(format: "%02x", $0) }.joined()
    }
}
