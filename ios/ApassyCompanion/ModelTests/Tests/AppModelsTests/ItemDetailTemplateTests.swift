import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

/// The structured types on the item screen, and the preview and the export of a stored file. Every
/// value is synthetic.
@MainActor
@Suite("ItemDetailModel, structured items")
struct ItemDetailTemplateTests {
    private static let pdf = Data("%PDF-1.4 synthetic".utf8)

    /// A saved item of a structured type, open on the screen.
    private func open(
        service: String, main: String, value: String, details: [DraftField], title: String = "Synthetic item",
        check: ScriptedOwnerCheck = ScriptedOwnerCheck(), lifetime: Duration = .seconds(30)
    ) async throws -> (model: ItemDetailModel, vault: VaultModel, log: VaultRecorder, spy: SpyVaultService) {
        let spy = SpyVaultService()
        let (vault, log) = makeVault(service: spy, check: check)
        await vault.start()
        vault.stopSync()
        let draft = ItemDraft(
            title: title, kind: .custom, notes: "", tags: [],
            fields: [.named("service", service, secret: false), .named(main, value, secret: true)] + details)
        let saved = try await spy.save(id: nil, revision: nil, draft: draft)
        let model = ItemDetailModel(id: saved.id, vault: vault, revealLifetime: lifetime)
        await model.load()
        return (model, vault, log, spy)
    }

    private func openFile(
        contents: Data = Self.pdf, format: String = "PDF", check: ScriptedOwnerCheck = ScriptedOwnerCheck(),
        lifetime: Duration = .seconds(30)
    ) async throws -> (model: ItemDetailModel, vault: VaultModel, log: VaultRecorder, spy: SpyVaultService) {
        try await open(
            service: "File", main: "file_data", value: contents.base64EncodedString(),
            details: [
                .detail("File name", "private-name.pdf", secret: true), .detail("Format", format, secret: false),
                .detail("Size", "\(contents.count) bytes", secret: false),
            ], title: "Travel insurance", check: check, lifetime: lifetime)
    }

    private func labels(_ model: ItemDetailModel) -> [String] {
        model.detail?.detailRows.map(\.field.label) ?? []
    }

    private func temporaryFolder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("r9-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    // MARK: Rows

    @Test("a card has its names, its order, and the network in the row of the issuer")
    func card() async throws {
        let (model, _, _, _) = try await open(
            service: "Payment card", main: "card_number", value: "4000000000000002",
            details: [
                .detail("Shop", "Synthetic", secret: false), .detail("Security code", "123", secret: true),
                .detail("Expiry", "2028-09", secret: false), .detail("Network", "Visa", secret: false),
                .detail("Cardholder", "Synthetic Owner", secret: true),
                .detail("Issuer", "Atlas", secret: false),
            ])
        #expect(model.detail?.template == .card)
        #expect(labels(model) == ["Issuer", "Card number", "Cardholder", "Expiry", "Security code", "Shop"])
        let rows = try #require(model.detail?.detailRows)
        #expect(rows[0].aside == "Visa")
        #expect(rows[3].display(rows[3].field.value ?? "") == "09/28")
    }

    @Test("the number of a document has the name of its type")
    func identity() async throws {
        let (model, _, _, _) = try await open(
            service: "Identity document", main: "document_number", value: "SYN0001",
            details: [.detail("Document type", "Passport", secret: false)])
        #expect(labels(model) == ["Passport number", "Document type"])
    }

    @Test("bank, note, and Wi-Fi items have the name of their main field")
    func mainNames() async throws {
        for template in [R9Template.bank, .note, .wifi] {
            let (model, _, _, _) = try await open(
                service: template.marker, main: template.mainName, value: "synthetic", details: [])
            #expect(model.detail?.template == template)
            #expect(labels(model) == [template.main.label])
        }
    }

    @Test("an Other item with the same service keeps its fields as they are")
    func other() async throws {
        let (model, _, _, _) = try await open(
            service: "Payment card", main: "my_secret", value: "synthetic", details: [])
        #expect(model.detail?.template == nil)
        #expect(model.detail?.detailRows.map(\.field) == model.detail?.fields)
    }

    @Test("a detail with another protection is not the field of the type")
    func otherProtection() async throws {
        let (model, _, _, _) = try await open(
            service: "Payment card", main: "card_number", value: "4000000000000002",
            details: [.detail("PIN", "0000", secret: false)])
        #expect(model.detail?.detailRows.last?.field.label == "PIN")
        #expect(model.detail?.detailRows.last?.part == nil)
    }

    @Test("the owner check names the field as the screen does, and shows that field only")
    func oneField() async throws {
        let check = ScriptedOwnerCheck()
        let (model, _, _, _) = try await open(
            service: "Payment card", main: "card_number", value: "4000000000000002",
            details: [.detail("Security code", "123", secret: true)], check: check)
        let number = try #require(model.detail?.detailRows.first?.field)
        await model.reveal(number)
        #expect(check.reasons == ["Show the card number of “Synthetic item”"])
        #expect(Array(model.revealed.keys) == ["card_number"])
    }

    // MARK: The file

    @Test("the encoded contents of a file have no row, and no action shows or copies them")
    func encodedContents() async throws {
        let check = ScriptedOwnerCheck()
        let (model, _, log, _) = try await openFile(check: check)
        #expect(labels(model) == ["File name", "Format", "Size"])
        let contents = try #require(model.detail?.fields.first { $0.name == "file_data" })
        await model.reveal(contents)
        await model.copy(contents)
        await model.showLargeType(contents)
        #expect(check.calls == 0)
        #expect(model.revealed.isEmpty)
        #expect(model.largeType == nil)
        #expect(log.copies.isEmpty)
    }

    @Test("a preview asks once, reads no other field, and goes after its lifetime")
    func preview() async throws {
        let check = ScriptedOwnerCheck()
        let (model, _, _, _) = try await openFile(check: check, lifetime: .milliseconds(80))
        await model.previewFile()
        #expect(model.filePreview?.contents == Self.pdf)
        #expect(check.calls == 1)
        #expect(model.revealed.isEmpty)
        #expect(await waitUntil(seconds: 1) { model.filePreview == nil })
    }

    @Test("a drop of revealed values closes the preview")
    func previewDropped() async throws {
        let (model, _, _, _) = try await openFile()
        await model.previewFile()
        #expect(model.filePreview != nil)
        model.dropSecrets()
        #expect(model.filePreview == nil)
    }

    @Test("a new revision closes the preview")
    func previewRevision() async throws {
        let (model, _, _, spy) = try await openFile()
        await model.previewFile()
        let row = try #require(model.detail?.row)
        let draft = ItemDraft(
            title: row.title, kind: .custom, notes: "", tags: [],
            fields: [.named("service", "File", secret: false), .named("file_data", nil, secret: true)])
        _ = try await spy.save(id: row.id, revision: row.revision, draft: draft)
        await model.load()
        #expect(model.filePreview == nil)
    }

    @Test("contents that arrive after the background or a lock are not shown")
    func previewAfterLeaving() async throws {
        let (away, awayVault, _, awaySpy) = try await openFile()
        await awaySpy.setReadHook(.reveal) { await MainActor.run { awayVault.enterBackground() } }
        await away.previewFile()
        await awayVault.settle()
        #expect(away.filePreview == nil)

        let (locked, lockedVault, _, lockedSpy) = try await openFile()
        await lockedSpy.setReadHook(.reveal) { await lockedVault.lock() }
        await locked.previewFile()
        #expect(locked.filePreview == nil)
    }

    @Test("a format without a preview is not read")
    func noPreview() async throws {
        let check = ScriptedOwnerCheck()
        let (model, _, _, _) = try await openFile(format: "HTML", check: check)
        #expect(model.filePreviewKind == nil)
        await model.previewFile()
        #expect(check.calls == 0)
    }

    @Test("contents of another format are not shown")
    func mismatch() async throws {
        let (model, _, _, _) = try await openFile(contents: Data("<html></html>".utf8))
        await model.previewFile()
        #expect(model.filePreview == nil)
        #expect(model.fileNotice?.isProblem == true)
    }

    @Test("an export writes the contents with the title of the item, after one owner check")
    func export() async throws {
        let folder = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let check = ScriptedOwnerCheck()
        let (model, _, _, _) = try await openFile(check: check)
        await model.exportFile(to: folder)
        await model.exportFile(to: folder)
        #expect(check.reasons == Array(repeating: "Export the file of “Travel insurance”", count: 2))
        #expect(model.fileNotice?.isProblem == false)
        // The second copy does not replace the first one, and the hidden file name is not used.
        let names = try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
        #expect(names == ["Travel insurance 2.pdf", "Travel insurance.pdf"])
        #expect(try Data(contentsOf: folder.appendingPathComponent("Travel insurance.pdf")) == Self.pdf)
    }

    @Test("an export that the vault interrupts writes nothing")
    func exportInterrupted() async throws {
        let folder = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let (model, vault, _, spy) = try await openFile()
        await spy.setReadHook(.reveal) { await vault.lock() }
        await model.exportFile(to: folder)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
        #expect(model.fileNotice?.isProblem == true)
    }

    // MARK: Rules of a file

    @Test("an exported name stays in its folder and has the extension once")
    func exportName() {
        #expect(ItemDetailFile.exportName(title: "Policy", format: "PDF") == "Policy.pdf")
        #expect(ItemDetailFile.exportName(title: "Policy.PDF", format: "PDF") == "Policy.PDF")
        #expect(ItemDetailFile.exportName(title: "../a:b", format: "File") == "..-a-b")
        #expect(ItemDetailFile.exportName(title: "Policy", format: "../sh") == "Policy")
    }

    @Test("text with control characters or another encoding has no preview")
    func text() {
        #expect(ItemDetailFile.text(Data(repeating: 65, count: 128 * 1024)) != nil)
        #expect(ItemDetailFile.text(Data(repeating: 65, count: 128 * 1024 + 1)) == nil)
        #expect(ItemDetailFile.text(Data("one\r\n\ttwo".utf8)) == "one\r\n\ttwo")
        #expect(ItemDetailFile.text(Data([0x61, 0x1B, 0x5B])) == nil)
        #expect(ItemDetailFile.text(Data([0xFF, 0xFE, 0x61])) == nil)
    }

    @Test("the first bytes decide whether contents are a picture")
    func pictures() {
        #expect(ItemDetailFile.Kind.image.matches(Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])))
        #expect(ItemDetailFile.Kind.image.matches(Data([0, 0, 0, 24] + Array("ftypheic".utf8))))
        #expect(!ItemDetailFile.Kind.image.matches(Data("<svg xmlns=".utf8)))
        #expect(!ItemDetailFile.Kind.image.matches(Data()))
    }
}
