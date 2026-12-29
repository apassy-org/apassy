import Foundation
import Testing
@testable import ApassyMacKit

private let seed = "JBSWY3DPEHPK3PXP"
private let gitHub = "otpauth://totp/GitHub:owner@example.com?secret=\(seed)&issuer=GitHub"

@Test func readsTheNamesOfASetupLink() throws {
    let cases = [
        (gitHub, "GitHub", "owner@example.com", "GitHub"),
        ("OTPAUTH://TOTP/Acme%20Co:me%40acme.test?secret=\(seed)", "Acme Co", "me@acme.test", "Acme Co"),
        ("otpauth://totp/me?secret=\(seed)&issuer=Big+Corp&digits=8&period=60&algorithm=sha256", "Big Corp", "me", "Big Corp"),
        ("otpauth://totp/me?secret=\(seed)", "", "me", "me"),
        ("otpauth://totp/me?secret=JBSW+Y3DP+EHPK+3PXP", "", "me", "me"),
        // Some services omit the label.
        ("otpauth://totp?secret=\(seed)", "", "", "One-time password"),
        ("otpauth://totp/a%0Ab%E2%80%AE:me?secret=\(seed)", "ab", "me", "ab"),
    ]
    for (text, issuer, account, name) in cases {
        let link = try SetupCodeLink(try #require(URL(string: text)))
        #expect(link.issuer == issuer)
        #expect(link.account == account)
        #expect(link.name == name)
        #expect(link.uri == text)
    }
    let long = try SetupCodeLink("otpauth://totp/\(String(repeating: "ż", count: 200)):me?secret=\(seed)")
    #expect(long.issuer.utf8.count == 100)
}

@Test func refusesTheLinksThatTheCoreRefuses() {
    #expect(throws: SetupCodeLinkError.counterBased) {
        try SetupCodeLink("otpauth://hotp/me?secret=\(seed)&counter=1")
    }
    for text in [
        "https://example.com/?secret=\(seed)", "otpauth://totp", "otpauth://totp/me", "otpauth://other/me?secret=\(seed)",
        "otpauth://totp/me?secret=", "otpauth://totp/me?secret=ABCDEFGH", "otpauth://totp/me?secret=JBSWY3DPEHPK3PX1",
        "otpauth://totp/me?secret=\(seed)A", "otpauth://totp/me?secret=\(seed)&secret=\(seed)",
        "otpauth://totp/me?secret=\(seed)&digits=5", "otpauth://totp/me?secret=\(seed)&period=10",
        "otpauth://totp/me?secret=\(seed)&algorithm=MD5", "otpauth://totp/me?secret=\(seed)&algorithm=%C5%BFha1", "otpauth://totp/me#?secret=%ZZ",
        "otpauth://totp/\(String(repeating: "a", count: 2048))?secret=\(seed)",
    ] {
        #expect(throws: SetupCodeLinkError.invalid) { try SetupCodeLink(text) }
    }
}

@Test func aSetupLinkNeverPrintsItsSeed() throws {
    let link = try SetupCodeLink(gitHub)
    var dumped = ""
    dump(link, to: &dumped)
    for text in ["\(link)", String(reflecting: link), dumped, String(describing: Optional(link))] {
        #expect(!text.contains(seed))
    }
}

@MainActor
@Test func theInboxKeepsTheLastLinkForALimitedTime() async throws {
    let (ticks, tick) = AsyncStream<Void>.makeStream()
    let inbox = SetupCodeInbox(sleep: { duration in
        #expect(duration == .seconds(600))
        for await _ in ticks { return }
        throw CancellationError()
    })
    #expect(!inbox.receive(try #require(URL(string: "https://example.com"))))
    #expect(inbox.sequence == 0)

    #expect(inbox.receive(try #require(URL(string: "otpauth://totp/First?secret=\(seed)"))))
    #expect(inbox.receive(try #require(URL(string: gitHub))))
    #expect(inbox.sequence == 2)
    // A link that is not valid leaves the waiting one alone.
    #expect(inbox.receive(try #require(URL(string: "otpauth://hotp/me?secret=\(seed)&counter=1"))))
    #expect(inbox.refusal == SetupCodeLinkError.counterBased.message)
    #expect(inbox.sequence == 2)
    #expect(inbox.open()?.issuer == "GitHub")
    #expect(inbox.open() == nil)

    // A lock under the open sheet keeps the link. The owner's close ends it.
    inbox.putBack()
    #expect(inbox.isWaiting)
    #expect(inbox.open()?.issuer == "GitHub")
    inbox.close()
    inbox.putBack()
    #expect(inbox.open() == nil)

    // The end of one sheet does not end a link that came while it was open.
    #expect(inbox.receive(try #require(URL(string: gitHub))))
    #expect(inbox.open() != nil)
    #expect(inbox.receive(try #require(URL(string: "otpauth://totp/Second?secret=\(seed)"))))
    inbox.close()
    #expect(inbox.open()?.account == "Second")

    let late = SetupCodeInbox(sleep: { _ in })
    #expect(late.receive(try #require(URL(string: gitHub))))
    try await waitUntil { !late.isWaiting }
    late.putBack()
    #expect(late.open() == nil)
    tick.finish()
}

@MainActor
@Test func suggestsTheLoginOfTheServiceAndAddsTheCode() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let form = try await makeForm(gitHub, core: core)
    #expect(form.choice == .login(14))
    #expect(form.usernames[14] == "owner@example.com")
    #expect(form.replaces == nil)
    #expect(form.canSave)

    #expect(await form.save()?.id == 14)
    let item = try await core.item(id: 14)
    #expect(item.details.map(\.label) == ["One-time password"])
    #expect(item.details.allSatisfy { $0.totp && $0.hidden && $0.value == nil })
    #expect(item.username == "owner@example.com")

    // The second code takes the place of the first one, and the form says so before the save.
    let second = try await makeForm(gitHub, core: core)
    #expect(second.replaces == "One-time password")
    #expect(await second.save()?.id == 14)
    #expect(try await core.item(id: 14).details.count == 1)
}

@MainActor
@Test func theAccountAloneSelectsNoLogin() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let form = try await makeForm("otpauth://totp/Elsewhere:owner@example.com?secret=\(seed)", core: core)
    #expect(form.choice == .newLogin)
    #expect(form.shownLogins.first?.id == 14)
    form.query = "nothing like this"
    #expect(form.shownLogins.isEmpty)
}

@MainActor
@Test func aNewLoginNeedsAPasswordAndGetsTheCode() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let form = try await makeForm("otpauth://totp/Wise:me@example.com?secret=\(seed)", core: core)
    #expect(form.choice == .newLogin)
    #expect(form.name == "Wise")
    #expect(form.username == "me@example.com")
    #expect(!form.canSave)
    #expect(await form.save() == nil)

    form.password = "synthetic"
    let saved = try #require(await form.save())
    #expect(form.password.isEmpty)
    let item = try await core.item(id: saved.id)
    #expect(item.name == "Wise")
    #expect(item.kind == .login)
    #expect(item.details.map(\.totp) == [true])
}

@MainActor
@Test func aLoginWithTwoCodesOrALaterChangeIsNotSaved() async throws {
    let core = MacCore(transport: FakeTransport(state: .unlocked))
    let editor = ItemEditModel(core: core)
    let form = try await makeForm(gitHub, core: core)
    #expect(form.canSave)

    let stored = try await editor.form(id: 14)
    var draft = ItemEditorDraft(stored)
    draft.details = ["OTP", "TOTP"].map { .init(draft: ItemDraftDetail(label: $0, hidden: true)) }
    let input = try draft.submission()
    _ = try await editor.save(
        input.draft, original: stored, secrets: input.secrets, detailSecrets: [SecretInput(seed), SecretInput(seed)]
    )

    #expect(await form.save() == nil)
    #expect(form.error == "The login changed. Choose it again.")
    await form.choose(.login(14))
    #expect(!form.canSave)
    #expect(form.error?.contains("more than one code") == true)
    #expect(try await core.item(id: 14).details.count == 2)
}

@MainActor
private func makeForm(_ text: String, core: MacCore) async throws -> SetupCodeForm {
    let form = SetupCodeForm(link: try SetupCodeLink(text), core: core, editor: ItemEditModel(core: core))
    await form.load()
    return form
}

@MainActor
private func waitUntil(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(3))
    while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
    #expect(condition())
}
