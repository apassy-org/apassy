import Testing
@testable import ApassyMacKit

@Test func accountPanelShowsTheSentenceOfTheCode() {
    let busy = AccountFailure.panelNotice(code: "busy", text: "core text")
    #expect(busy.text == "Another account action is running. Wait until it ends, then try again.")
    #expect(busy.instruction == nil)
    #expect(busy.action == .refresh)

    let network = AccountFailure.panelNotice(code: "network", text: nil)
    #expect(network.text == AccountFailure.text(code: "network", text: nil))
}

@Test func accountPanelShowsTheCoreTextOnlyForAnUnknownCode() {
    let unknown = AccountFailure.panelNotice(code: "new_code", text: "The relay\nsaid no.")
    #expect(unknown.text == "The relay said no.")
    let empty = AccountFailure.panelNotice(code: "new_code", text: nil)
    #expect(empty.text == "Apassy could not finish this action. Try again.")
}

@Test func accountPanelKeepsTheGenericTextWithoutACode() {
    let notice = AccountFailure.panelNotice(code: nil, text: "ignored")
    #expect(notice.text == "Apassy could not finish the account action.")
    #expect(notice.instruction == "Try again.")
    #expect(notice.action == .refresh)
}
