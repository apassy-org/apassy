import ApassyVaultKit
import Foundation

/// The people of a vault as the sharing screen shows them. Anything that this iPhone could not
/// verify is `unknown`, never "not shared".
enum SharingPeople: Equatable {
    /// Apassy Connect was not asked yet.
    case checking
    /// `complete` is false when there can be more people.
    case people([SharingPerson], complete: Bool)
    case notShared
    case unknown(title: String, message: String)

    init(_ connect: SharingConnect) {
        switch connect.state {
        case .notAsked:
            self = .checking
        case .none:
            self = .unknown(
                title: "Not on Apassy Connect",
                message: "This iPhone is not on an Apassy Connect account, so it cannot show who else has this vault.")
        case .removed:
            self = .unknown(
                title: "This iPhone was removed",
                message: "It is not a device of your Apassy Connect account any more. Check sharing on your Mac.")
        case .joinAgain:
            self = .unknown(
                title: "Connect this iPhone again",
                message: "Join your Apassy Connect account again in Settings to see who has this vault.")
        case .offline:
            self = .unknown(
                title: "Apassy Connect did not answer",
                message: "Check the connection and try again. Sharing may have changed.")
        case .unavailable:
            self = .unknown(
                title: "People are not available", message: connect.message ?? "Apassy Connect could not show them now.")
        case .account:
            self = Self.account(connect)
        }
    }

    private static func account(_ connect: SharingConnect) -> SharingPeople {
        guard let share = connect.vault else {
            return .unknown(
                title: "People are not available", message: connect.message ?? "Apassy Connect did not show them.")
        }
        switch share.state {
        case .owner, .member:
            return .people(share.people, complete: share.complete)
        case .notShared where share.complete:
            return .notShared
        case .notShared, .unverified:
            return .unknown(
                title: "Not verified",
                message: "This iPhone could not verify who has this vault. Check sharing on your Mac.")
        }
    }
}

/// One consequence of a move, in words. The symbol only supports them.
struct SharingImpact: Identifiable, Equatable {
    let id: String
    let symbol: String
    let title: String
    let detail: String
}

/// The words of the sharing and the move screens.
enum SharingText {
    // MARK: People

    /// Both roles read and change every item of the vault.
    static let permission = "Can edit"

    /// The name is a hint of Apassy Connect; without one, the start of the account ID.
    static func name(_ person: SharingPerson) -> String {
        let name = person.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let shown = name.isEmpty ? "Account \(person.accountID.prefix(8))" : AccessText.escaped(name)
        return person.isMe ? "\(shown) (you)" : shown
    }

    static func initials(_ person: SharingPerson) -> String {
        let words = person.name.split(whereSeparator: { !$0.isLetter && !$0.isNumber })
        let picked = words.count > 1 ? [words[0], words[words.count - 1]] : Array(words.prefix(1))
        let letters = picked.compactMap(\.first).map(String.init).joined().uppercased()
        return letters.isEmpty ? "?" : letters
    }

    static func role(_ person: SharingPerson) -> String {
        switch person.role {
        case .owner: "Owner"
        case .member: "Member"
        }
    }

    /// Where the access comes from. People have whole vaults, so a folder and an item inherit it.
    static func source(_ person: SharingPerson, target: SharingTarget, vaultName: String) -> String {
        let source = target == .vault ? role(person) : "\(role(person)) · Via \(vaultName) vault"
        return person.ending ? "\(source) · Access is ending" : source
    }

    static func peopleNote(target: SharingTarget, complete: Bool) -> String {
        let access: String
        switch target {
        case .vault:
            access = "Everyone here can read and change every item, including new ones. "
                + "Changes sync to all of them. Joining needs the vault passphrase."
        case .folder:
            access = "Access comes from the vault. Apassy cannot share one folder with a person."
        case .item:
            access = "Access comes from the vault. Apassy cannot share one item with a person."
        }
        return complete ? access : access + " The owner may share the vault with more people than this iPhone can see."
    }

    static let managePeople =
        "To add or remove a person, use Apassy on your Mac. It needs the owner check of a computer."

    // MARK: Links

    static func day(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .omitted)
    }

    static func moment(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .shortened)
    }

    static func audience(_ link: SharedLink) -> String {
        switch link.addresses.count {
        case 0: "Anyone with the link"
        case 1: "1 email address"
        default: "\(link.addresses.count) email addresses"
        }
    }

    static func state(_ link: SharedLink) -> String {
        switch link.state {
        case .live: "Until \(day(link.expiresAt))"
        case .expired: "Expired"
        case .opened: "Already opened"
        case .notListed: "Ended"
        }
    }

    static func relationTitle(_ relation: SharedLink.Relation, target: SharingTarget) -> String {
        switch (relation, target) {
        case (.direct, .folder): "This folder"
        case (.direct, _): "This item"
        case (.inherited, _): "Folders that contain it"
        case (.inside, .vault): "In this vault"
        case (.inside, _): "Inside this folder"
        }
    }

    /// A link is a copy, so its folder says nothing sure about the items that are there now.
    static func relationNote(_ relation: SharedLink.Relation) -> String? {
        relation == .inherited
            ? "These links show a copy of a folder. The copy holds this only if it was there when the link was made."
            : nil
    }

    static func copyNote(_ link: SharedLink) -> String {
        "This link shows a copy from \(moment(link.createdAt)). Later changes and moves do not reach it."
    }

    static let createLink = "To make a link, use Share in Apassy on your Mac."

    static func opens(_ count: Int) -> String {
        switch count {
        case 0: "Not opened"
        case 1: "Opened once"
        default: "Opened \(count) times"
        }
    }

    /// Why this iPhone cannot revoke the link now; nil when it can.
    static func revokeRefusal(_ link: SharedLink, connect: SharingConnect) -> String? {
        switch connect.state {
        case .notAsked: return "Checking the link with Apassy Connect…"
        case .none, .removed, .joinAgain:
            return "This iPhone is not on your Apassy Connect account. Revoke the link on your Mac."
        case .offline, .unavailable: return "Apassy Connect did not answer. Try again to revoke the link."
        case .account: break
        }
        switch link.mine {
        case true?: return nil
        case false?: return "Another account made this link. Only that account can revoke it."
        case nil: return "This iPhone could not verify who made this link. Revoke it on your Mac."
        }
    }

    static func revokeAction(_ link: SharedLink) -> String { link.isLive ? "Revoke link" : "Remove from list" }

    static func revokeMessage(_ link: SharedLink) -> String {
        link.isLive
            ? "The link stops working for everyone. A person who opened it can still have the values. Change them if needed."
            : "The link does not work any more. This removes it from your vault."
    }

    // MARK: The move

    static func source(_ review: MoveReview) -> String { review.from?.label ?? FolderTree.noFolder }

    static func destination(_ review: MoveReview) -> String {
        review.to?.label ?? (review.stays.isEmpty ? FolderTree.noFolder : "No new folder")
    }

    /// What a move changes and what it leaves, by name.
    static func impacts(_ review: MoveReview, people: SharingPeople) -> [SharingImpact] {
        let access = [
            peopleImpact(people, vaultName: review.vaultName),
            SharingImpact(
                id: "agents", symbol: "checkmark.shield", title: "Agents keep access",
                detail: "They see the new folder. A saved approval on a Mac can end, and the Mac then asks you again."),
        ]
        guard !review.links.isEmpty else {
            return access + [
                SharingImpact(
                    id: "links", symbol: "link", title: "No public link is affected",
                    detail: "No live link shows this item or one of these folders.")
            ]
        }
        return access + review.links.map(impact)
    }

    /// People have the whole vault, so a move inside it changes nobody's access.
    private static func peopleImpact(_ people: SharingPeople, vaultName: String) -> SharingImpact {
        let title: String
        let detail: String
        switch people {
        case .notShared:
            title = "Not shared with other people"
            detail = "The “\(vaultName)” vault is not shared through Apassy Connect. The move does not change that."
        case .people(let people, let complete):
            title = "People keep access"
            let names = people.filter { !$0.isMe }.map(name).formatted(.list(type: .and))
            detail = "\(names)\(complete ? "" : ", and others who have it,") can still read and change this item "
                + "through the “\(vaultName)” vault."
        case .checking, .unknown:
            title = "People keep access"
            detail = "Everyone who has the “\(vaultName)” vault can still read and change this item."
        }
        return SharingImpact(id: "people", symbol: "person.2", title: title, detail: detail)
    }

    private static func impact(_ link: MoveLink) -> SharingImpact {
        let copy = "copy from \(day(link.createdAt))"
        let words: (title: String, detail: String) =
            switch link.relation {
            case .item:
                ("Link “\(link.name)” stays live", "It still shows its \(copy) of this item.")
            case .leaves:
                ("Link “\(link.name)” stays live", "The item leaves this folder, but the \(copy) can still show it.")
            case .enters:
                ("Link “\(link.name)” does not change", "The move adds nothing to its \(copy).")
            case .stays:
                ("Link “\(link.name)” does not change", "The item stays in this folder. The link keeps its \(copy).")
            }
        return SharingImpact(id: link.uuid, symbol: "link", title: words.title, detail: words.detail)
    }
}
