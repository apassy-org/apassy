import Foundation

public enum AccountAction: Equatable, Sendable {
    case unlock, signIn, refresh, forget, forgetOld
    case choosePlan, reopenPayment, checkAgain, manageBilling, newCode, acknowledgeCode, syncAgain

    public var title: String {
        switch self {
        case .unlock: "Unlock"
        case .signIn: "Sign In Again"
        case .refresh: "Try Again"
        case .forget: "Forget Account…"
        case .forgetOld: "Forget and Add Again…"
        case .choosePlan: "Choose a Plan…"
        case .reopenPayment: "Open the Page Again"
        case .checkAgain: "Check Again"
        case .manageBilling: "Manage Billing…"
        case .newCode: "Make a New Code…"
        case .acknowledgeCode: "I Know"
        case .syncAgain: "Sync Again"
        }
    }
}

public struct AccountNotice: Equatable, Sendable {
    public let text: String
    public var instruction: String?
    public var action: AccountAction?

    public init(text: String, instruction: String? = nil, action: AccountAction? = nil) {
        self.text = text
        self.instruction = instruction
        self.action = action
    }
}

public extension AccountSnapshot {
    var stateNotice: AccountNotice? {
        switch state {
        case "none", "open": nil
        case "loading": .init(text: "Opening your account…")
        case "locked": .init(text: "Unlock a vault to see your account.", action: .unlock)
        case "signed_out":
            .init(text: "macOS did not open your account.", instruction: "Confirm when macOS asks.", action: .signIn)
        case "unreachable":
            .init(
                text: "Apassy Connect cannot be reached.",
                instruction: checkedAt.map {
                    let time = Date(timeIntervalSince1970: Double($0)).formatted(.dateTime.hour().minute())
                    return "Showing the state of \(time)."
                } ?? "Try again when you are online.",
                action: .refresh
            )
        case "removed":
            .init(
                text: "This Mac was removed from the account. Vaults stay here and do not sync.",
                instruction: "Forget the account on this Mac.", action: .forget
            )
        case "old":
            .init(text: "This account was saved by an earlier version.", instruction: "Add this Mac again.", action: .forgetOld)
        case "unsupported": .init(text: "Accounts need the installed Apassy app.")
        default: .init(text: AccountText.plain(text ?? "This account state is unavailable."))
        }
    }

    var recoveryNotice: AccountNotice? {
        switch recovery {
        case "unseen":
            .init(text: "You have not seen this account's recovery code.", action: .newCode)
        case "changed":
            .init(
                text: AccountText.plain(text ?? "The recovery code was changed on another device."),
                action: .acknowledgeCode
            )
        default: nil
        }
    }
}

public extension AccountPlan {
    var notice: AccountNotice? {
        let date = until.map { Date(timeIntervalSince1970: Double($0)).formatted(.dateTime.day().month(.wide)) }
        switch status {
        case "none": return .init(text: "Choose a plan to sync through Apassy Connect.", action: canBuy ? .choosePlan : nil)
        // The page can be opened again only from a known checkout flow (see ConnectModel.notice(for:)).
        case "pending": return .init(text: "Waiting for the payment.", action: .checkAgain)
        case "active", "trialing":
            return .init(text: status == "active" ? "Active" : "Trial",
                         instruction: text.map { AccountText.plain($0) }, action: canManage ? .manageBilling : nil)
        case "past_due":
            let instruction = date.map { "Update the payment method by \($0)." } ?? "Update the payment method."
            return .init(text: "The payment failed.", instruction: instruction, action: canManage ? .manageBilling : nil)
        case "read_only":
            return .init(text: "Your plan ended. Changes from other devices still arrive. Changes from this Mac stay here.",
                         action: canBuy ? .choosePlan : nil)
        case "suspended":
            let instruction = date.map { "The copies at Apassy Connect are deleted on \($0)." }
            return .init(text: "Sync is paused.", instruction: instruction, action: canManage ? .manageBilling : nil)
        default:
            return text.map { .init(text: AccountText.plain($0)) }
        }
    }
}

public extension AccountFlow {
    var waitingChangeWarning: String? {
        guard let waitingChangeVault else { return nil }
        let name = AccountText.plain(waitingChangeVault)
        let count = waitingChangeCount ?? 1
        switch count {
        case 0, 1: return "The latest changes of “\(name)” are only on this Mac."
        case 2: return "The latest changes of “\(name)” and 1 other vault are only on this Mac."
        default: return "The latest changes of “\(name)” and \(count - 1) other vaults are only on this Mac."
        }
    }
}

public enum AccountText {
    /// Treat account and device labels as one line of plain text.
    public static func plain(_ value: String) -> String {
        let characters = value.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator: " "
            case .format where scalar.value != 0x200C && scalar.value != 0x200D: ""
            default: String(scalar)
            }
        }
        return characters.joined().split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }
}
