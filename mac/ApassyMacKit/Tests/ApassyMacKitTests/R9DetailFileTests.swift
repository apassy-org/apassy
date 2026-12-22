import CoreGraphics
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
@testable import ApassyMacKit

// The app target has no test bundle. AppSources holds symbolic links to the app files that these
// tests compile, as the model tests of the iPhone app do. All contents here are synthetic.

// MARK: Contents

@Test func aPreviewShowsPlainTextAsItIs() throws {
    let source = "<script>alert(1)</script>\r\n\tzażółć"
    guard case .text(let text) = try R9DetailFileReader.preview(Data(source.utf8)) else {
        Issue.record("Expected text")
        return
    }
    #expect(text == source)
}

@Test func aPreviewRefusesOtherBytes() {
    for bytes: [UInt8] in [[0x50, 0x4b, 0x03, 0x04, 0x00], [0xff, 0xfe, 0x41, 0x00], [0x41, 0x1b, 0x5b, 0x41]] {
        #expect(throws: R9DetailFileError.unsupported) { try R9DetailFileReader.preview(Data(bytes)) }
    }
    #expect(throws: R9DetailFileError.unsupported) {
        try R9DetailFileReader.preview(Data(repeating: 0x41, count: R9TemplateFile.maxBytes + 1))
    }
    #expect(throws: R9DetailFileError.damaged) { try R9DetailFileReader.preview(Data("%PDF-1.7 synthetic".utf8)) }
    #expect(throws: R9DetailFileError.damaged) {
        try R9DetailFileReader.preview(Data([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]))
    }
}

@Test func aPictureIsDecodedWithinTheLimit() throws {
    let contents = try syntheticPNG(width: 2_000, height: 500)
    guard case .image(let page) = try R9DetailFileReader.preview(contents) else {
        Issue.record("Expected a picture")
        return
    }
    #expect(page.image.width == Int(R9DetailFileReader.maxSide))
    #expect(page.image.height == 400)
}

@Test func aLongDocumentShowsItsFirstPages() throws {
    let count = R9DetailFileReader.maxPages + 3
    guard case .document(let pages, let pageCount) = try R9DetailFileReader.preview(syntheticPDF(pages: count)) else {
        Issue.record("Expected a document")
        return
    }
    #expect(pageCount == count)
    #expect(pages.map(\.id) == Array(1...R9DetailFileReader.maxPages))
    #expect(pages.allSatisfy { max($0.image.width, $0.image.height) == Int(R9DetailFileReader.maxSide) })
}

// MARK: Name and export

@Test func theSuggestedNameUsesOnlyPlainMetadata() {
    #expect(R9DetailFileName.suggested(for: fileItem(name: "Travel insurance", format: "PDF")) == "Travel insurance.pdf")
    #expect(R9DetailFileName.suggested(for: fileItem(name: "policy.pdf", format: "PDF")) == "policy.pdf")
    #expect(R9DetailFileName.suggested(for: fileItem(name: "Invoice 2026/12", format: "File")) == "Invoice 2026-12")
    #expect(R9DetailFileName.suggested(for: fileItem(name: "../../.profile", format: "../SH")) == "-..-.profile")
    #expect(R9DetailFileName.suggested(for: fileItem(name: "a\u{202e}b\n", format: "TXT")) == "ab.txt")
    #expect(R9DetailFileName.suggested(for: fileItem(name: " ", format: nil)) == "File")
}

@Test func aFormatWithoutPreviewAsksForNoOwnerCheck() {
    #expect(!R9DetailFileName.canPreview(fileItem(format: "ZIP")))
    #expect(R9DetailFileName.canPreview(fileItem(format: "PDF")))
    #expect(R9DetailFileName.canPreview(fileItem(format: nil)))
}

@Test func anExportMakesOneNewPrivateFile() throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.txt")

    #expect(R9DetailFileWriter.write(Data("synthetic".utf8), to: place) == .written)
    #expect(try Data(contentsOf: place) == Data("synthetic".utf8))
    #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["copy.txt"])
    let attributes = try FileManager.default.attributesOfItem(atPath: place.path)
    #expect(attributes[.type] as? FileAttributeType == .typeRegular)
    #expect(attributes[.posixPermissions] as? Int == 0o600)
    #expect(try place.resourceValues(forKeys: [.quarantinePropertiesKey]).quarantineProperties != nil)
    #expect(R9DetailFileWriter.write(Data("synthetic".utf8), to: folder.appendingPathComponent("none/copy.txt")) == .failed)
}

@Test func anExportedFileIsPrivateBeforeItHasContents() throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.txt")

    let outcome = R9DetailFileWriter.create(at: place) { handle in
        let attributes = try FileManager.default.attributesOfItem(atPath: place.path)
        #expect(attributes[.posixPermissions] as? Int == 0o600)
        #expect(attributes[.size] as? Int == 0)
        try handle.write(contentsOf: Data("synthetic".utf8))
    }
    #expect(outcome == .written)
}

@Test func anExportLeavesAnExistingFileAsItIs() throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.txt")
    let older = Data("an older and longer file".utf8)
    try older.write(to: place)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: place.path)

    #expect(R9DetailFileWriter.isTaken(place))
    #expect(R9DetailFileWriter.write(Data("synthetic".utf8), to: place) == .taken)
    #expect(try Data(contentsOf: place) == older)
    #expect(try FileManager.default.attributesOfItem(atPath: place.path)[.posixPermissions] as? Int == 0o755)
    #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == ["copy.txt"])
}

/// `create` gets the place itself here, because file coordination can resolve a link first.
@Test func anExportDoesNotFollowALink() throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let files = FileManager.default
    let target = folder.appendingPathComponent("target.txt")
    let older = Data("an older file".utf8)
    try older.write(to: target)
    let missing = folder.appendingPathComponent("missing.txt")

    for (name, destination) in [("link.txt", target), ("dangling.txt", missing)] {
        let link = folder.appendingPathComponent(name)
        try files.createSymbolicLink(at: link, withDestinationURL: destination)
        #expect(R9DetailFileWriter.isTaken(link))
        #expect(R9DetailFileWriter.create(at: link) { try $0.write(contentsOf: Data("synthetic".utf8)) } == .taken)
        #expect(R9DetailFileWriter.write(Data("synthetic".utf8), to: link) == .taken)
        #expect(try files.destinationOfSymbolicLink(atPath: link.path) == destination.path)
    }
    #expect(try Data(contentsOf: target) == older)
    #expect(!files.fileExists(atPath: missing.path))
}

@Test func aFailedExportRemovesOnlyItsOwnPart() throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.txt")

    let failed = R9DetailFileWriter.create(at: place) { handle in
        try handle.write(contentsOf: Data("synth".utf8))
        throw CocoaError(.fileWriteOutOfSpace)
    }
    #expect(failed == .failed)
    #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)

    // Another program puts its own file at the place before the write fails.
    let other = Data("another file".utf8)
    let replaced = R9DetailFileWriter.create(at: place) { _ in
        try FileManager.default.removeItem(at: place)
        try other.write(to: place)
        throw CocoaError(.fileWriteOutOfSpace)
    }
    #expect(replaced == .failed)
    #expect(try Data(contentsOf: place) == other)
}

// MARK: Access

@MainActor
@Test func aPreviewAsksForTheContentsAndEndsWithTheReveal() async throws {
    let clock = PreviewClock()
    let stage = try await FileStage(contents: Data("synthetic file".utf8), sleep: { _ in await clock.wait() })
    defer { stage.model.stop() }

    try await stage.confirm(.preview)
    try await until { stage.access.preview(in: stage.model) != nil }
    guard case .text(let text) = stage.access.preview(in: stage.model) else {
        Issue.record("Expected text")
        return
    }
    #expect(text == "synthetic file")
    #expect(await stage.requestedFields.values == ["file_data"])

    // The time of the reveal ends. The view reads nil at once, also before it follows the model.
    await clock.end()
    try await until { stage.model.revealed == nil }
    #expect(stage.access.preview(in: stage.model) == nil)
    stage.access.update(item: stage.item, model: stage.model)
    #expect(!stage.access.isBusy)
}

@MainActor
@Test func aPreviewEndsOnLockInTheBackgroundAndOnClose() async throws {
    let stage = try await FileStage(contents: Data("synthetic file".utf8))
    defer { stage.model.stop() }

    try await stage.confirm(.preview)
    try await until { stage.access.preview(in: stage.model) != nil }
    let first = try #require(stage.model.revealed)
    stage.access.discardContents(stage.model)
    #expect(stage.access.preview(in: stage.model) == nil)
    #expect(stage.model.revealed == nil)
    #expect(!first.hasValue("file_data"))

    try await stage.confirm(.preview)
    try await until { stage.access.preview(in: stage.model) != nil }
    await stage.transport.simulateAutoLock()
    await stage.model.receive(CoreEvent(topics: ["session"]))?.value
    #expect(stage.access.preview(in: stage.model) == nil)
}

@MainActor
@Test func aPreviewDoesNotOpenBehindAnotherApp() async throws {
    let stage = try await FileStage(contents: Data("synthetic file".utf8), isActive: false)
    defer { stage.model.stop() }

    try await stage.confirm(.preview)
    #expect(stage.model.revealed == nil)
    #expect(!stage.access.isBusy)
    #expect(stage.access.notice?.isProblem == true)
}

@MainActor
@Test func anUnknownFormatShowsAMessageAndDropsTheContents() async throws {
    let stage = try await FileStage(contents: Data([0x00, 0x01, 0x02]))
    defer { stage.model.stop() }

    try await stage.confirm(.preview)
    try await until { !stage.access.isBusy }
    #expect(stage.access.notice?.text == R9DetailFileError.unsupported.message)
    #expect(stage.model.revealed == nil)
}

@MainActor
@Test func anExportHidesTheContentsBeforeItWrites() async throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.bin")
    let contents = Data([0x00, 0x01, 0x02])
    let stage = try await FileStage(contents: contents)
    defer { stage.model.stop() }

    try await stage.confirm(.export(place))
    #expect(stage.model.revealed == nil)
    try await until { !stage.access.isBusy }
    #expect(stage.access.notice?.isProblem == false)
    #expect(try Data(contentsOf: place) == contents)
}

@MainActor
@Test func anExportToATakenNameAsksForNoOwnerCheck() async throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.txt")
    try Data("an older file".utf8).write(to: place)
    let stage = try await FileStage(contents: Data("synthetic file".utf8))
    defer { stage.model.stop() }

    await stage.access.start(.export(place), item: stage.item, model: stage.model)
    #expect(stage.model.ownerCheck == nil)
    #expect(!stage.access.isBusy)
    #expect(stage.access.notice?.isProblem == true)
    #expect(await stage.requestedFields.values.isEmpty)
    #expect(try Data(contentsOf: place) == Data("an older file".utf8))
}

@MainActor
@Test func aFileThatAppearsDuringTheOwnerCheckStays() async throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let place = folder.appendingPathComponent("copy.txt")
    let stage = try await FileStage(contents: Data("synthetic file".utf8))
    defer { stage.model.stop() }

    try await stage.confirm(.export(place)) { try Data("a newer file".utf8).write(to: place) }
    try await until { !stage.access.isBusy }
    #expect(stage.model.revealed == nil)
    #expect(stage.access.notice?.isProblem == true)
    #expect(try Data(contentsOf: place) == Data("a newer file".utf8))
}

@MainActor
@Test func aCancelledCheckWritesNothing() async throws {
    let folder = try temporaryFolder()
    defer { try? FileManager.default.removeItem(at: folder) }
    let stage = try await FileStage(contents: Data("synthetic file".utf8))
    defer { stage.model.stop() }

    await stage.access.start(
        .export(folder.appendingPathComponent("copy.txt")), item: stage.item, model: stage.model
    )
    try await until { stage.model.ownerCheck != nil }
    await stage.model.cancel(checkID: stage.model.ownerCheck?.checkID)
    stage.access.update(item: stage.item, model: stage.model)
    #expect(!stage.access.isBusy)
    #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
}

// MARK: Rows

@Test func aFileHasNoRowForItsContents() {
    let entries = R9DetailEntry.all(of: fileItem(name: "Travel insurance", format: "PDF"), template: .file)
    #expect(!entries.contains { $0.id == "file_data" })
    #expect(entries.map(title) == ["Format", "Size", "File name"])
}

@Test func aCardShowsItsFieldsInOrderAndKeepsCustomDetails() {
    let item = templateItem(.card, name: "Travel card", details: [
        Detail(name: "x_pin", label: "PIN", hidden: true),
        Detail(name: "x_note", label: "Lounge", value: "Synthetic"),
        Detail(name: "x_expiry", label: "Expiry", value: "2020-09"),
        Detail(name: "x_network", label: "Network", value: "Visa"),
        Detail(name: "x_issuer", label: "Issuer", value: "Atlas"),
        // The label of a field with another protection is a custom detail.
        Detail(name: "x_holder", label: "Cardholder", value: "Synthetic Name"),
    ])
    let entries = R9DetailEntry.all(of: item, template: .card)
    #expect(entries.map(title) == ["Issuer", "Card number", "Expiry", "PIN", "Lounge", "Cardholder"])
    guard case .value(_, let issuer, _) = entries[0].content, case .value(_, let date, let expiry) = entries[2].content
    else {
        Issue.record("Expected two visible values")
        return
    }
    #expect(issuer == "Atlas · Visa")
    #expect(date == "09/20")
    #expect(expiry == .expired)
}

@Test func aDocumentNamesItsNumberAndAFreeItemKeepsItsOwnRows() {
    let passport = templateItem(.identity, name: "Passport", details: [
        Detail(name: "x_type", label: "Document type", value: "Passport")
    ])
    #expect(R9DetailEntry.all(of: passport, template: .identity).map(title) == ["Document type", "Passport number"])

    let free = ItemDetails(
        id: 1, name: "Free", kind: .custom, service: "File", project: "", notes: "", username: "", website: "",
        host: "", revision: 1, archived: false, secretFields: [SecretField(name: "value", label: "Secret value")],
        details: []
    )
    #expect(free.template == nil)
    #expect(R9DetailSecret.all(of: free).map(\.label) == ["Secret value"])
}

// MARK: Support

/// A saved file item in the fake core, with reveal bytes that are a real encoded file.
@MainActor
private final class FileStage {
    let transport = FakeTransport(state: .unlocked)
    let model: ItemEditModel
    let access: R9DetailFileAccess
    let item: ItemDetails
    let requestedFields = FieldLog()

    init(
        contents: Data, isActive: Bool = true,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) async throws {
        let core = MacCore(transport: transport)
        let log = requestedFields
        model = ItemEditModel(core: core, sleep: sleep, readRevealed: { attempt in
            // The fake answers with its own sample. Take its field name and replace the value.
            let sample = try await core.itemRevealed(attempt)
            let field = R9Template.file.mainName
            if sample.hasValue(field) { await log.add(field) }
            if sample.hasValue(FileStage.nameField) { await log.add(FileStage.nameField) }
            let id = sample.id
            sample.wipe()
            let hex = contents.base64EncodedString().utf8.map { String(format: "%02x", $0) }.joined()
            return try RevealedSecrets.decode(SecretReply(Array(
                #"{"ok":true,"result":{"id":\#(id),"seconds":30,"values":[{"field":"\#(field)","label":"File","hex":"\#(hex)"}]}}"#.utf8
            )))
        })
        access = R9DetailFileAccess(isActive: { isActive })

        var draft = ItemDraft()
        draft.kind = .custom
        draft.name = "Synthetic file"
        draft.service = R9Template.file.marker
        draft.fieldName = R9Template.file.mainName
        draft.details = [
            ItemDraftDetail(label: R9TemplateFile.nameLabel, hidden: true),
            ItemDraftDetail(label: R9TemplateFile.formatLabel, value: "TXT"),
        ]
        let saved = try await core.itemSave(draft, original: nil, secrets: [:], detailSecrets: [])
        item = try await core.item(id: saved.id)
        model.start()
        await model.select(id: item.id, revision: item.revision)
    }

    nonisolated static let nameField = "x_" + R9TemplateFile.nameLabel.utf8.map { String(format: "%02x", $0) }.joined()

    /// Start and answer the owner check, and follow the model as the view does.
    func confirm(_ purpose: R9DetailFileAccess.Purpose, during: () throws -> Void = {}) async throws {
        await access.start(purpose, item: item, model: model)
        try await until { self.model.ownerCheck != nil }
        let check = try #require(model.ownerCheck)
        try during()
        await model.submitOwnerCheck(
            passphrase: VaultPassphrase(FakeTransport.fixturePassphrase), checkID: check.checkID
        )
        try await until { !self.model.isWorking }
        access.update(item: item, model: model)
    }
}

private actor FieldLog {
    private(set) var values: [String] = []
    func add(_ field: String) { values.append(field) }
}

/// Holds the hide timer of the model until the test ends it.
private actor PreviewClock {
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        await withCheckedContinuation { waiting.append($0) }
    }

    func end() async {
        while waiting.isEmpty { await Task.yield() }
        waiting.forEach { $0.resume() }
        waiting = []
    }
}

@MainActor
private func until(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now + .seconds(2)
    while !condition() && ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(5))
    }
    try #require(condition())
}

private func title(_ entry: R9DetailEntry) -> String {
    switch entry.content {
    case .secret(let secret): secret.label
    case .value(let label, _, _): label
    case .custom(let detail): detail.label
    }
}

private func templateItem(_ template: R9Template, name: String, details: [Detail]) -> ItemDetails {
    ItemDetails(
        id: 1, name: name, kind: .custom, service: template.marker, project: "", notes: "", username: "", website: "",
        host: "", revision: 1, archived: false,
        secretFields: [SecretField(name: template.mainName, label: template.mainName)], details: details
    )
}

private func fileItem(name: String = "Synthetic", format: String?) -> ItemDetails {
    templateItem(.file, name: name, details: [
        Detail(name: "x_name", label: R9TemplateFile.nameLabel, hidden: true),
        format.map { Detail(name: "x_format", label: R9TemplateFile.formatLabel, value: $0) },
        Detail(name: "x_size", label: R9TemplateFile.sizeLabel, value: "14 bytes"),
    ].compactMap { $0 })
}

private func temporaryFolder() throws -> URL {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("r9-detail-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
    return folder
}

private func syntheticPNG(width: Int, height: Int) throws -> Data {
    let context = try #require(CGContext(
        data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ))
    let image = try #require(context.makeImage())
    let data = NSMutableData()
    let destination = try #require(CGImageDestinationCreateWithData(data, UTType.png.identifier as CFString, 1, nil))
    CGImageDestinationAddImage(destination, image, nil)
    try #require(CGImageDestinationFinalize(destination))
    return data as Data
}

private func syntheticPDF(pages: Int) throws -> Data {
    let data = NSMutableData()
    var box = CGRect(x: 0, y: 0, width: 200, height: 300)
    let consumer = try #require(CGDataConsumer(data: data))
    let context = try #require(CGContext(consumer: consumer, mediaBox: &box, nil))
    for _ in 0..<pages {
        context.beginPDFPage(nil)
        context.fill(CGRect(x: 20, y: 20, width: 40, height: 40))
        context.endPDFPage()
    }
    context.closePDF()
    return data as Data
}
