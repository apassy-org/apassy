import ApassyVaultKit
import Foundation
import Testing

@testable import AppModels

@MainActor
@Suite("Credential looks and options")
struct CredentialOptionsTests {
    private let service = PreviewVaultService(empty: false, unlocked: true)

    private func row(
        kind: ItemKind = .login, subtitle: String = "", provider: String? = nil, production: Bool? = nil
    ) -> ItemRow {
        ItemRow(
            id: 1, revision: 1, title: "Title", kind: kind, subtitle: subtitle, websites: [], tags: [],
            archived: false, hasTotp: false, conflictOf: nil, addedAt: nil, changedAt: nil, usedAt: nil,
            provider: provider, production: production)
    }

    /// A detail from the preview vault with the environment set as the test says.
    private func detail(
        _ id: UInt64 = 100, environment: CredentialEnvironment?, source: DeclarationSource?
    ) async throws -> ItemDetail {
        var detail = try await service.item(id: id)
        detail.environment = environment
        detail.environmentSource = source
        return detail
    }

    // MARK: Looks

    @Test("a known provider gets its mark in its colors, and a letter when it has no mark")
    func tileOfProvider() {
        #expect(ProviderTileStyle.of(provider: "Stripe", title: "x", kind: .apiKey)
            == ProviderTileStyle(mark: .brand("mark-stripe"), rgb: 0x428DFF))
        #expect(ProviderTileStyle.of(provider: nil, title: "Netflix", kind: .login)
            == ProviderTileStyle(mark: .brand("mark-netflix"), rgb: 0x141414))
        #expect(ProviderTileStyle.of(provider: "OpenAI", title: "x", kind: .apiKey)
            == ProviderTileStyle(mark: .letter("O"), rgb: 0x10A37F))
        #expect(ProviderTileStyle.of(provider: nil, title: "Slack bot", kind: .apiKey).mark == .letter("S"))
    }

    @Test("the provider wins over the title, and a mark needs the whole name of the company")
    func tileNeedsTheWholeName() {
        #expect(ProviderTileStyle.of(provider: "Stripe", title: "Stripe · GitHub Sponsors", kind: .apiKey).mark
            == .brand("mark-stripe"))
        #expect(ProviderTileStyle.of(provider: nil, title: "Nonlinear Labs", kind: .apiKey).mark == .kind(.apiKey))
        #expect(ProviderTileStyle.of(provider: nil, title: "GitHubToken", kind: .apiKey).mark == .brand("mark-github"))
        #expect(ProviderTileStyle.of(provider: nil, title: "api.stripe.com", kind: .custom).mark
            == .brand("mark-stripe"))
    }

    @Test("a word is found only where it stands alone")
    func wholeWords() {
        #expect(WholeWord.ranges(of: "app", in: "A happy app of the App team").count == 2)
        #expect(WholeWord.ranges(of: "stripe", in: "STRIPE_SECRET_KEY").count == 1)
        #expect(WholeWord.ranges(of: "aws", in: "laws and awsome").isEmpty)
        #expect(WholeWord.ranges(of: "", in: "text").isEmpty)
    }

    @Test("every mark is an image of the app with its vector file")
    func marksAreInTheAssets() throws {
        let marks = URL(filePath: #filePath).deletingLastPathComponent()
            .appending(path: "../../../Resources/Assets.xcassets/Marks").standardizedFileURL
        #expect(ProviderTileStyle.assets.count > 10)
        for name in ProviderTileStyle.assets {
            let file = marks.appending(path: "\(name).imageset/\(name).svg")
            #expect(FileManager.default.fileExists(atPath: file.path), "\(name)")
        }
    }

    @Test("a list row has two inks for a name, and its short value at the end")
    func rowTexts() throws {
        #expect(CredentialLooks.titleParts("Stripe · Payments") == ("Stripe", "Payments"))
        #expect(CredentialLooks.titleParts("Netflix") == ("Netflix", nil))
        #expect(CredentialLooks.titleParts("Stripe · ") == ("Stripe · ", nil))
        #expect(CredentialLooks.rowDetail(row(kind: .login, subtitle: "alice"), hasPlace: true) == "alice")
        #expect(CredentialLooks.rowDetail(row(kind: .apiKey), hasPlace: true) == nil)
        #expect(CredentialLooks.rowDetail(row(kind: .apiKey), hasPlace: false) == "API key")
        #expect(CredentialLooks.sshKeyType(row(kind: .sshKey, subtitle: "ssh-ed25519 AAAA x")) == "Ed25519")
        #expect(CredentialLooks.sshKeyType(row(kind: .sshKey, subtitle: "deploy@ci")) == nil)
        #expect(CredentialLooks.sshKeyType(row(kind: .login, subtitle: "ssh-rsa")) == nil)
    }

    @Test("a fingerprint is that of ssh-keygen")
    func fingerprint() {
        // `ssh-keygen -lf` of a synthetic public key.
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f test"
        #expect(CredentialLooks.fingerprint(publicKey: key) == "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA")
        #expect(CredentialLooks.fingerprint(publicKey: "deploy@ci") == nil)
    }

    #if DEBUG
        @Test("the plain details of the design scenes stand at the end of their rows")
        func trailingValues() async throws {
            let service = PreviewVaultService(designScenesAt: Date())
            try await service.openAdditionalVault(
                id: PreviewVaultService.DesignScenes.personal, passphrase: PreviewVaultService.passphrase)
            let personal = service.bound(to: PreviewVaultService.DesignScenes.personal)
            var found: [String: String] = [:]
            for item in try await personal.items(archived: .no) {
                found[item.title] = CredentialLooks.trailing(try await personal.item(id: item.id))
            }
            #expect(found["Travel card"] == "09/28")
            #expect(found["Passport"] == "2031")
            // The decimal mark is that of the language.
            #expect(found["Travel insurance"] == Int64(1_800_000).formatted(ByteCountFormatStyle(style: .file)))
            #expect(found["Home handover"] == nil)
            #expect(found["Everyday account"] == nil)
        }
    #endif

    @Test("without a provider, the service in the subtitle picks the tile, as the Mac's provider or service")
    func tileOfService() {
        let token = ItemRow(
            id: 1, revision: 1, title: "DNS token", kind: .apiKey, subtitle: "cloudflare", websites: [], tags: [],
            archived: false, hasTotp: false, conflictOf: nil, addedAt: nil, changedAt: nil, usedAt: nil)
        #expect(ProviderTileStyle.of(token) == ProviderTileStyle(mark: .brand("mark-cloudflare"), rgb: 0xFFF3E6))
        // The provider of the declaration comes first.
        #expect(ProviderTileStyle.of(row(kind: .apiKey, subtitle: "cloudflare", provider: "Stripe"))
            == ProviderTileStyle(mark: .brand("mark-stripe"), rgb: 0x428DFF))
        #expect(ProviderTileStyle.of(row(kind: .custom, subtitle: "github"))
            == ProviderTileStyle(mark: .brand("mark-github"), rgb: 0xF5F5F5))
        #expect(ProviderTileStyle.of(row(kind: .sshKey, subtitle: "sentry"))
            == ProviderTileStyle(mark: .brand("mark-sentry"), rgb: 0x402322))
        // A username, a host, and a public key name no service.
        #expect(ProviderTileStyle.of(row(kind: .login, subtitle: "stripe-admin")).mark == .kind(.login))
        #expect(ProviderTileStyle.of(row(kind: .database, subtitle: "github.example.com")).mark == .kind(.database))
        #expect(ProviderTileStyle.of(row(kind: .sshKey, subtitle: "ssh-ed25519 AAAAC3Nz github")).mark == .kind(.sshKey))
        #expect(ProviderTileStyle.of(row(kind: .apiKey)).mark == .kind(.apiKey))
    }

    @Test("PostgreSQL gets its mark, and an unknown provider the tile of its kind")
    func tileOfDatabaseAndKind() {
        #expect(ProviderTileStyle.of(provider: "PostgreSQL", title: "x", kind: .database)
            == ProviderTileStyle(mark: .brand("mark-postgresql"), rgb: 0x336791))
        let unknown = ProviderTileStyle.of(provider: "Nobody", title: "Something", kind: .apiKey)
        #expect(unknown.mark == .kind(.apiKey))
        #expect(unknown.rgb == nil)
    }

    @Test("detailLine shows the username of a login and the kind of anything else")
    func detailLine() {
        #expect(CredentialLooks.detailLine(row(kind: .login, subtitle: "alice")) == "alice")
        #expect(CredentialLooks.detailLine(row(kind: .apiKey, subtitle: "stripe")) == "API key")
        #expect(CredentialLooks.detailLine(row(kind: .login)) == "Login")
    }

    @Test("headerLine joins the provider and the kind")
    func headerLine() {
        #expect(CredentialLooks.headerLine(row(kind: .apiKey, provider: "Stripe")) == "Stripe · API key")
        #expect(CredentialLooks.headerLine(row(kind: .apiKey)) == "API key")
    }

    @Test("the environment cap shows a confirmed environment and hides a default")
    func environmentCap() async throws {
        let production = try await detail(101, environment: .production, source: .signal)
        #expect(CredentialLooks.environmentCap(production) == CredentialLooks.Cap(label: "Production", red: true))
        let development = try await detail(100, environment: .development, source: .owner)
        #expect(CredentialLooks.environmentCap(development) == CredentialLooks.Cap(label: "Development", red: false))
        let unconfirmed = try await detail(103, environment: .production, source: .default)
        #expect(CredentialLooks.environmentCap(unconfirmed) == nil)
    }

    // MARK: Which change needs the owner

    @Test("turning Always ask off needs the owner, turning it on does not")
    func alwaysAskNeedsOwner() {
        #expect(CredentialOptions.alwaysAskNeedsOwner(from: true, to: false))
        #expect(!CredentialOptions.alwaysAskNeedsOwner(from: false, to: true))
        #expect(!CredentialOptions.alwaysAskNeedsOwner(from: true, to: true))
        #expect(!CredentialOptions.alwaysAskNeedsOwner(from: false, to: false))
    }

    @Test("every environment but production needs the owner, as on the Mac")
    func environmentNeedsOwner() async throws {
        let production = try await detail(environment: .production, source: .owner)
        #expect(CredentialOptions.environmentNeedsOwner(production, to: .development))
        #expect(!CredentialOptions.environmentNeedsOwner(production, to: .production))

        let development = try await detail(environment: .development, source: .owner)
        #expect(CredentialOptions.environmentNeedsOwner(development, to: .staging))
        #expect(CredentialOptions.environmentNeedsOwner(development, to: .local))

        let unconfirmed = try await detail(environment: .development, source: .default)
        #expect(CredentialOptions.environmentNeedsOwner(unconfirmed, to: .development))

        // Without a declaration every choice needs the check, production too, as on the Mac.
        let none = try await detail(environment: nil, source: nil)
        #expect(CredentialOptions.environmentNeedsOwner(none, to: .production))
        #expect(CredentialOptions.environmentNeedsOwner(none, to: .staging))
    }

    @Test("the Options group shows only when the core sends Always ask me")
    func optionsAvailable() async throws {
        #expect(CredentialOptions.isAvailable(try await service.item(id: 100)))
        var older = try await service.item(id: 100)
        older.alwaysAsk = nil
        older.environment = nil
        older.environmentSource = nil
        #expect(!CredentialOptions.isAvailable(older))
    }

    // MARK: VaultModel

    private func unlockedVault(check: ScriptedOwnerCheck = ScriptedOwnerCheck()) async -> VaultModel {
        let (vault, _) = makeVault(service: PreviewVaultService(empty: false, unlocked: true), check: check)
        await vault.start()
        vault.stopSync()
        return vault
    }

    @Test("start reads the folders of the vault")
    func startReadsFolders() async {
        let vault = await unlockedVault()
        #expect(vault.hasFolders)
        #expect(vault.folders.count == 3)
        #expect(vault.folderTree.pathLabel(PreviewOrganize.FolderID.billing) == "Acme / Billing")
    }

    @Test("a folder can be made and renamed")
    func createAndRenameFolder() async throws {
        let vault = await unlockedVault()
        let made = await vault.createFolder(parent: PreviewOrganize.FolderID.acme, name: "Payroll")
        let folder = try #require(made)
        #expect(folder.name == "Payroll")
        #expect(vault.folders.contains { $0.uuid == folder.uuid && $0.parent == PreviewOrganize.FolderID.acme })
        #expect(vault.folders.count == 4)

        #expect(await vault.renameFolder(folder, to: "Salaries"))
        #expect(vault.folders.first { $0.uuid == folder.uuid }?.name == "Salaries")
    }

    @Test("deleting a folder moves its credentials up and deletes none")
    func deleteFolder() async throws {
        let vault = await unlockedVault()
        let acme = try #require(vault.folders.first { $0.uuid == PreviewOrganize.FolderID.acme })
        let before = vault.items.count
        let inAcme = vault.items.filter { $0.folder == acme.uuid }.count
        #expect(inAcme > 0)

        let moved = await vault.deleteFolder(acme)
        #expect(moved == inAcme)
        #expect(vault.items.count == before)
        #expect(!vault.folders.contains { $0.uuid == acme.uuid })
        #expect(vault.folders.first { $0.uuid == PreviewOrganize.FolderID.billing }?.parent == nil)
        #expect(!vault.items.contains { $0.folder == acme.uuid })
    }

    @Test("moveItem puts a credential in a folder")
    func moveItem() async {
        let vault = await unlockedVault()
        #expect(vault.item(102)?.folder == nil)
        #expect(await vault.moveItem(102, to: PreviewOrganize.FolderID.personal))
        #expect(vault.item(102)?.folder == PreviewOrganize.FolderID.personal)
    }

    @Test("a credential added to a second folder is in both; moving or removing leaves one")
    func addAndRemoveFolder() async {
        let vault = await unlockedVault()
        let billing = PreviewOrganize.FolderID.billing
        let personal = PreviewOrganize.FolderID.personal
        #expect(await vault.moveItem(102, to: billing))
        #expect(await vault.addToFolder(102, folder: personal))
        #expect(vault.item(102)?.folders == [billing, personal])
        #expect(vault.folderTree.items(in: billing, of: vault.items).contains { $0.id == 102 })
        #expect(vault.folderTree.items(in: personal, of: vault.items).contains { $0.id == 102 })

        let model = ItemDetailModel(id: 102, vault: vault)
        await model.load()
        #expect(model.folderPlaces.map(\.title) == ["Acme / Billing", "Personal"])

        #expect(await vault.removeFromFolder(102, folder: billing))
        #expect(vault.item(102)?.folders == [personal])
        #expect(await vault.addToFolder(102, folder: billing))
        #expect(await vault.moveItem(102, to: billing))
        #expect(vault.item(102)?.folders == [billing])
        #expect(await vault.removeFromFolder(102, folder: billing))
        #expect(vault.item(102)?.folders == [])
        await model.load()
        #expect(model.folderPlaces == [FolderPlace(folder: nil, title: "No folder")])
    }

    @Test("Move to Folder… in a folder list replaces only that folder (ADR 0047 §2)")
    func moveFromTheListFolder() async {
        let vault = await unlockedVault()
        let billing = PreviewOrganize.FolderID.billing
        let personal = PreviewOrganize.FolderID.personal
        let acme = PreviewOrganize.FolderID.acme
        #expect(await vault.moveItem(102, to: billing))
        #expect(await vault.addToFolder(102, folder: personal))
        // In the list of "Personal": "Personal" goes, "Acme" takes its place, "Billing" stays.
        #expect(await vault.moveItem(102, from: personal, to: acme))
        #expect(vault.item(102)?.folders == [billing, acme])
        // In the list of "Acme", which holds "Billing" below it: "Acme" itself is replaced.
        #expect(await vault.moveItem(102, from: acme, to: nil))
        #expect(vault.item(102)?.folders == [billing])
        // A list that does not hold it any more changes nothing.
        #expect(!(await vault.moveItem(102, from: personal, to: acme)))
        #expect(vault.item(102)?.folders == [billing])
        // "All credentials": every folder is replaced.
        #expect(await vault.addToFolder(102, folder: personal))
        #expect(await vault.moveItem(102, to: acme))
        #expect(vault.item(102)?.folders == [acme])
    }

    // MARK: ItemDetailModel

    private func detailModel(
        _ id: UInt64, check: ScriptedOwnerCheck = ScriptedOwnerCheck()
    ) async -> (ItemDetailModel, VaultModel) {
        let vault = await unlockedVault(check: check)
        let model = ItemDetailModel(id: id, vault: vault, revealLifetime: .milliseconds(80))
        await model.load()
        return (model, vault)
    }

    /// Runs `action`, which asks the owner: Face ID says no, so the passphrase prompt shows, and
    /// the owner closes it.
    private func refused(by vault: VaultModel, _ action: @escaping () async -> Void) async {
        let task = Task { await action() }
        #expect(await waitUntil { vault.gate.prompt != nil })
        vault.gate.cancel()
        await task.value
    }

    @Test("Always ask turns on at once and turns off only after the owner check")
    func setAlwaysAsk() async {
        let check = ScriptedOwnerCheck(answer: false)
        let (model, vault) = await detailModel(100, check: check)
        #expect(model.detail?.alwaysAsk == false)

        await model.setAlwaysAsk(true)
        #expect(model.detail?.alwaysAsk == true)
        #expect(check.calls == 0)

        await refused(by: vault) { await model.setAlwaysAsk(false) }
        #expect(model.detail?.alwaysAsk == true)
        #expect(check.calls == 1)

        check.answer = true
        await model.setAlwaysAsk(false)
        #expect(model.detail?.alwaysAsk == false)
        #expect(check.reasons.last == "Turn off “Always ask me” for “GitHub”. Apassy may then allow a use without asking you.")
        #expect(!model.isSavingOptions)
    }

    @Test("a less careful environment waits for the owner, production does not")
    func setEnvironment() async {
        let check = ScriptedOwnerCheck(answer: false)
        let (model, vault) = await detailModel(101, check: check)
        #expect(model.detail?.environment == .production)
        #expect(vault.item(101)?.production == true)

        await refused(by: vault) { await model.setEnvironment(.development) }
        #expect(model.detail?.environment == .production)
        #expect(check.calls == 1)

        check.answer = true
        await model.setEnvironment(.development)
        #expect(check.calls == 2)
        #expect(model.detail?.environment == .development)
        #expect(model.detail?.environmentSource == .owner)
        #expect(vault.item(101)?.production == false)

        await model.setEnvironment(.production)
        #expect(check.calls == 2)
        #expect(model.detail?.environment == .production)
        #expect(vault.item(101)?.production == true)
    }

    @Test("a weaker option says its effect before the owner check, and Cancel changes nothing")
    func questionBeforeTheOwnerCheck() async throws {
        let check = ScriptedOwnerCheck(answer: true)
        let (model, _) = await detailModel(101, check: check)
        #expect(model.question(for: .alwaysAskOff) == nil, "It is off")
        #expect(model.question(for: .environment(.production)) == nil, "Stricter, or the same")
        let question = try #require(model.question(for: .environment(.development)))
        #expect(question.title == "Mark “Stripe live key” as development?")
        #expect(
            question.message
                == "Production checks will not apply to it. Apassy may allow more uses by agents without asking you.")
        #expect(question.action == "Mark as development")
        // The question alone asks no owner and changes nothing.
        #expect(check.calls == 0)
        #expect(model.detail?.environment == .production)

        // "Always ask me" came on meanwhile: the old words are not true, so the old yes does nothing.
        await model.setAlwaysAsk(true)
        await model.apply(question)
        #expect(check.calls == 0)
        #expect(model.detail?.environment == .production)
        let strict = try #require(model.question(for: .environment(.development)))
        #expect(strict.message.hasSuffix("“Always ask me” stays on, so each use still waits for you."))

        await model.apply(strict)
        #expect(
            check.reasons == [
                "Mark “Stripe live key” as development. Apassy is less careful with it than with production."
            ])
        #expect(model.detail?.environment == .development)
        // The environments below production have the same checks, but the owner check stays.
        #expect(model.question(for: .environment(.staging)) == nil)
        await model.setEnvironment(.staging)
        #expect(check.calls == 2)

        let off = try #require(model.question(for: .alwaysAskOff))
        #expect(off.message.hasPrefix("Apassy may then allow an agent to use it without asking you."))
        await model.apply(off)
        #expect(check.calls == 3)
        #expect(model.detail?.alwaysAsk == false)
    }

    @Test("the folder label follows a move")
    func folderLabel() async {
        let (model, vault) = await detailModel(100)
        #expect(model.folderLabel == "Acme")
        #expect(await vault.moveItem(100, to: PreviewOrganize.FolderID.billing))
        await model.load()
        #expect(model.folderLabel == "Acme / Billing")
    }

    @Test("the first environment of a credential without a declaration waits for the owner, production too")
    func firstEnvironmentNeedsOwner() async {
        let check = ScriptedOwnerCheck(answer: false)
        let (model, vault) = await detailModel(102, check: check)
        #expect(model.detail?.environment == nil)

        await refused(by: vault) { await model.setEnvironment(.production) }
        #expect(model.detail?.environment == nil)
        #expect(check.calls == 1)

        check.answer = true
        await model.setEnvironment(.production)
        #expect(check.calls == 2)
        #expect(check.reasons.last == "Mark “OpenAI” as production")
        #expect(model.detail?.environment == .production)
        #expect(model.detail?.environmentSource == .owner)
    }
}
