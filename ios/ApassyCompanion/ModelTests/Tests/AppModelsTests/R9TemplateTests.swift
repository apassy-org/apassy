import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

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

private func storedFields(_ draft: ItemDraft) -> [String] {
    draft.fields.map { field in
        let name = field.label ?? field.name ?? ""
        guard field.secret else { return "\(name)=\(field.value ?? "")" }
        let kept = field.label == nil ? "kept" : "kept \(field.name ?? "nothing")"
        return "\(name)*=" + (field.value ?? kept)
    }
}

private func name(_ label: String) -> String {
    "x_" + label.utf8.map { String(format: "%02x", $0) }.joined()
}

/// A stored item as the core gives it.
private func detail(_ template: R9Template, service: String? = nil, _ details: [FieldView]) -> ItemDetail {
    let service = service ?? template.marker
    return ItemDetail(
        row: makeRow(1, "Synthetic", kind: .custom, subtitle: service), notes: "",
        fields: [
            FieldView(name: template.mainName, label: template.mainName, secret: true, value: nil, role: .other, custom: false),
            FieldView(name: "service", label: "Service", secret: false, value: service, role: .service, custom: false),
        ] + details)
}

private func hidden(_ label: String) -> FieldView {
    FieldView(name: name(label), label: label, secret: true, value: nil, role: .other, custom: true)
}

private func plain(_ label: String, _ value: String) -> FieldView {
    FieldView(name: name(label), label: label, secret: false, value: value, role: .other, custom: true)
}

@Suite("R9Template")
struct R9TemplateTests {
    @Test("the schema is the storage format") func theSchemaIsTheStorageFormat() {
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

    @Test("a free item keeps its own form") func aFreeItemKeepsItsOwnForm() {
        #expect(R9Template.inList(isCustom: true, service: "Wi-Fi") == .wifi)
        #expect(R9Template.inList(isCustom: false, service: "Wi-Fi") == nil)
        #expect(R9Template.inList(isCustom: true, service: "wi-fi router") == nil)
        #expect(R9Template.inDetails(isCustom: true, service: "Secure note", mainName: "note") == .note)
        // An imported note has the field but no marker, and a free item can have another field.
        #expect(R9Template.inDetails(isCustom: true, service: "", mainName: "note") == nil)
        #expect(R9Template.inDetails(isCustom: true, service: "Secure note", mainName: "secret") == nil)
    }

    @Test("a value has one stored form") func valuesHaveOneStoredForm() throws {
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

    @Test("expiry tells no date from no end") func expiryTellsNoDateFromNoEnd() throws {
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

    @Test("a file keeps its bytes and its limit") func aFileKeepsItsBytesAndItsLimit() throws {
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

    @Test("only the contents of a file can be long") func onlyTheContentsOfAFileCanBeLong() throws {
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

    @Test("rows are found by type, and a type is no provider")
    func rows() {
        let card = makeRow(1, "Amazon card", kind: .custom, subtitle: "Payment card")
        let other = makeRow(2, "Token", kind: .custom, subtitle: "github")
        #expect(R9TemplateFilter.payments.includes(card))
        #expect(!R9TemplateFilter.other.includes(card))
        #expect(R9TemplateFilter.other.includes(other))
        #expect(R9TemplateFilter.logins.includes(makeRow(3, "Mail")))
        #expect(CredentialLooks.detailLine(card) == "Payment card")
        #expect(CredentialLooks.symbol(card) == "creditcard")
        #expect(ProviderTileStyle.of(card).mark == .kind(.custom))
        #expect(CredentialLooks.detailLine(other) == "Other")
    }
}

@MainActor
@Suite("R9Template editor")
struct R9TemplateEditorTests {
    @Test("a card has one stored form")
    func card() {
        let editor = ItemEditorModel(type: .template(.card))
        #expect(!editor.hasChanges)
        #expect(!editor.validationMessages.isEmpty)
        editor.title = "Travel card"
        editor.customValue = "4111 1111 1111 1111"
        editor.template?.values = [
            "Issuer": " Example Bank ", "Network": "Visa", "Expiry": "09/28", "Cardholder": "Synthetic Owner",
            "Security code": "123",
        ]
        editor.details = [.init(label: "Region", value: "Synthetic", hidden: false)]
        #expect(editor.validationMessages.isEmpty)
        #expect(editor.hasChanges)
        #expect(editor.draft().kind == .custom)
        #expect(storedFields(editor.draft()) == storedCard)
        // The fields that anyone reads without an owner check have no protected value.
        let readable = editor.draft().fields.filter { !$0.secret }.compactMap(\.value).joined()
        for secret in ["4111", "Synthetic Owner", "123"] { #expect(!readable.contains(secret)) }
    }

    @Test("an edit keeps hidden values, unknown fields, and their protection")
    func edit() {
        let editor = ItemEditorModel(
            detail: detail(
                .card,
                [
                    plain("Expiry", "someday"), hidden("Security code"), hidden("Phone PIN"),
                    plain("Cardholder", "Synthetic Owner"),
                ]))
        #expect(editor.type == .template(.card))
        #expect(!editor.hasChanges)
        #expect(editor.validationMessages.isEmpty)
        #expect(editor.details.map(\.label) == ["Phone PIN", "Cardholder"])
        #expect(editor.template?.fields.contains { $0.label == "Cardholder" } == false)
        #expect(
            storedFields(editor.draft()) == [
                "service=Payment card", "card_number*=kept", "Expiry=someday",
                "Security code*=kept \(name("Security code"))", "Phone PIN*=kept \(name("Phone PIN"))",
                "Cardholder=Synthetic Owner",
            ])
    }

    @Test("an item without the marker keeps the form of the kind Other")
    func freeItem() {
        let editor = ItemEditorModel(detail: detail(.note, service: "Example", [plain("Region", "Synthetic")]))
        #expect(editor.type == .other)
        #expect(editor.template == nil)
        #expect(storedFields(editor.draft()) == ["note*=kept", "Region=Synthetic", "service=Example"])
    }

    @Test("a new note asks the owner for each use, and a Wi-Fi password does not")
    func alwaysAsk() async throws {
        // This service refuses a separate change of the options, so the save itself sets them.
        let service = SpyVaultService()
        let (vault, _) = makeVault(service: service)
        await vault.start()
        defer { vault.stopSync() }
        let note = ItemEditorModel(type: .template(.note))
        note.title = "Home handover"
        note.customValue = "synthetic note"
        let savedNote = try #require(await note.save(in: vault))
        #expect(try await service.item(id: savedNote.id).alwaysAsk == true)
        #expect(!note.isUnfinished)

        let wifi = ItemEditorModel(type: .template(.wifi))
        wifi.title = "Studio"
        wifi.customValue = "synthetic wifi words"
        wifi.template?.values["Network name"] = "Studio"
        let savedWifi = try #require(await wifi.save(in: vault))
        #expect(try await service.item(id: savedWifi.id).alwaysAsk == false)
    }

    @Test("an edit keeps Always ask me off after the owner turned it off")
    func editKeepsTheSetting() async throws {
        let service = SpyVaultService(organize: true)
        let (vault, _) = makeVault(service: service)
        await vault.start()
        defer { vault.stopSync() }
        let new = ItemEditorModel(type: .template(.note))
        new.title = "Home handover"
        new.customValue = "synthetic note"
        let saved = try #require(await new.save(in: vault))
        try await service.setItemOptions(id: saved.id, alwaysAsk: false, environment: nil)

        let editor = ItemEditorModel(detail: try await service.item(id: saved.id))
        editor.title = "Home handover 2"
        #expect(await editor.save(in: vault) != nil)
        #expect(try await service.item(id: saved.id).alwaysAsk == false)
        #expect(await service.saveCalls.count == 2)
    }

    @Test("a stored note shows only after the owner check, and is no change until it is edited")
    func showNote() async throws {
        let service = SpyVaultService(organize: true)
        let check = ScriptedOwnerCheck(answer: true)
        let (vault, _) = makeVault(service: service, check: check)
        await vault.start()
        defer { vault.stopSync() }
        let new = ItemEditorModel(type: .template(.note))
        new.title = "Home handover"
        new.customValue = "synthetic note"
        let saved = try #require(await new.save(in: vault))

        let editor = ItemEditorModel(detail: try await service.item(id: saved.id))
        #expect(editor.type == .template(.note))
        let calls = check.calls
        await editor.showNote(in: vault)
        #expect(check.calls == calls + 1)
        #expect(editor.customValue == "synthetic note")
        #expect(!editor.hasChanges)
        #expect(editor.draft().fields.contains(.named("note", nil, secret: true)))
        editor.hideNote()
        #expect(editor.customValue.isEmpty)

        await editor.showNote(in: vault)
        editor.customValue += " and more"
        editor.hideNote()
        #expect(editor.hasChanges)
        #expect(editor.draft().fields.contains(.named("note", "synthetic note and more", secret: true)))
    }

    @Test("a large file goes to the core, and a refusal names the limit of the vault")
    func largeFile() async throws {
        let service = SpyVaultService(organize: true)
        let (vault, _) = makeVault(service: service)
        await vault.start()
        defer { vault.stopSync() }
        let editor = ItemEditorModel(type: .template(.file))
        editor.title = "Synthetic scan"
        let file = try R9TemplateFile(
            name: "synthetic.bin", contents: Data(repeating: 7, count: R9TemplateFile.maxBytes))
        editor.attach(file)
        #expect(editor.validationMessages.isEmpty)
        let main = editor.draft().fields.first { $0.name == R9Template.file.mainName }
        #expect(main?.value?.utf8.count == R9TemplateFile.maxEncodedBytes)

        // The core gives no reason when the files of the vault are over their limit together.
        await service.setSaveHook { throw VaultError(.invalidInput, "Synthetic refusal.") }
        #expect(await editor.save(in: vault) == nil)
        #expect(editor.error?.contains(R9TemplateFile.refusedHelp) == true)
        #expect(editor.customValue.utf8.count == R9TemplateFile.maxEncodedBytes)
        await service.setSaveHook(nil)
        #expect(await editor.save(in: vault) != nil)
        #expect(editor.error == nil)

        // The check of the attached file does not cover another text.
        editor.customValue = "not base64!"
        #expect(!editor.validationMessages.isEmpty)
    }

    @Test("a stored file comes back with one owner check")
    func file() async throws {
        let service = SpyVaultService(organize: true)
        let check = ScriptedOwnerCheck(answer: true)
        let (vault, _) = makeVault(service: service, check: check)
        await vault.start()
        defer { vault.stopSync() }
        let editor = ItemEditorModel(type: .template(.file))
        editor.title = "Travel insurance"
        #expect(editor.validationMessages == ["Choose a file."])
        let file = try R9TemplateFile(name: "synthetic.txt", contents: Data("hi".utf8))
        editor.attach(file)
        let saved = try #require(await editor.save(in: vault))
        let item = try await service.item(id: saved.id)
        #expect(item.template == .file)
        // The name is protected: no list, search, or catalog has it.
        #expect(!item.fields.contains { $0.value?.contains("synthetic") == true })
        let calls = check.calls
        let encoded = try #require(
            await vault.releaseSecret(itemID: saved.id, field: R9Template.file.mainName, reason: "Synthetic check"))
        #expect(check.calls == calls + 1)
        #expect(try R9TemplateFile(name: file.name, encoded: encoded) == file)
        let name = try #require(item.fields.first { $0.custom && $0.label == R9TemplateFile.nameLabel })
        #expect(name.secret)
        #expect(try await service.reveal(id: saved.id, field: name.name) == file.name)
    }
}
