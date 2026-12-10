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

@Test func accountPanelRowsHaveNoSheetToClose() {
    let signedOut = AccountFailure.panelNotice(code: "signed_out", text: nil)
    #expect(signedOut.text == "macOS did not open your account.")
    #expect(signedOut.action == .signIn)
    let plan = AccountFailure.panelNotice(code: "plan_needed", text: nil)
    #expect(plan.text == "This needs a plan.")
    #expect(plan.action == .choosePlan)
    for code in ["removed", "exists"] {
        #expect(AccountFailure.panelNotice(code: code, text: nil).action == nil)
    }
    let codes = ["cancelled", "expired", "wrong_passphrase", "owner_check_failed", "busy", "payment_open", "locked",
                 "changed", "network", "limit", "removed", "signed_out", "plan_needed", "not_ready", "not_found",
                 "exists", "invalid_input", "io", "unavailable", "invalid_url", "new_code"]
    for code in codes {
        #expect(!AccountFailure.panelNotice(code: code, text: nil).text.contains("Close this"), "\(code)")
    }
}
