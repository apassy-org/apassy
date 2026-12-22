import Foundation

/// What a person can do with an item.
public enum AccessRole: Int, Comparable, Sendable {
    case read, edit, owner

    public static func < (left: Self, right: Self) -> Bool { left.rawValue < right.rawValue }

    public var title: String {
        switch self {
        case .read: "Can read"
        case .edit: "Can edit"
        case .owner: "Owner"
        }
    }
}

/// Where synced access comes from. A public link is not a source: it holds a copy.
public enum AccessSource: Hashable, Sendable {
    case vault(name: String)
    case folder(uuid: String, name: String)
    case item

    /// The access came with something that contains the item.
    public var isInherited: Bool { self != .item }

    public var title: String {
        switch self {
        case .vault(let name): "Via \(name) vault"
        case .folder(_, let name): "Via \(name) folder"
        case .item: "Direct · Only this item"
        }
    }
}

public struct AccessPerson: Hashable, Identifiable, Sendable {
    public let id: String
    public let name: String

    public init(id: String, name: String) {
        self.id = id
        self.name = name
    }

    public var initials: String {
        let words = name.split(whereSeparator: { !$0.isLetter && !$0.isNumber })
        let letters = words.count > 1 ? [words[0], words[words.count - 1]] : Array(words.prefix(1))
        return letters.compactMap(\.first).map(String.init).joined().uppercased()
    }
}

/// One way in which one person has access.
public struct AccessGrant: Hashable, Sendable {
    public let person: AccessPerson
    public let role: AccessRole
    public let source: AccessSource
    /// For example an invitation that the person has not finished.
    public let note: String?

    public init(person: AccessPerson, role: AccessRole, source: AccessSource, note: String? = nil) {
        self.person = person
        self.role = role
        self.source = source
        self.note = note
    }
}

/// What one person has before and after a step, with every grant of that person counted.
public struct AccessChange: Equatable, Identifiable, Sendable {
    public enum Effect: Equatable, Sendable {
        case loses, gains, changes(from: AccessRole, to: AccessRole), keeps

        /// The words carry the meaning. A color only supports them.
        public var title: String {
            switch self {
            case .loses: "Loses access"
            case .gains: "Gains access"
            case .changes(_, let role): role == .read ? "Can only read" : "\(role.title) now"
            case .keeps: "Keeps access"
            }
        }

        fileprivate var order: Int {
            switch self {
            case .loses: 0
            case .gains: 1
            case .changes: 2
            case .keeps: 3
            }
        }
    }

    public let person: AccessPerson
    public let effect: Effect
    /// The grants that explain the effect: the lost ones for a loss, else those after the step.
    public let grants: [AccessGrant]

    public var id: String { person.id }

    public var detail: String {
        guard let first = grants.first else { return "" }
        let more = grants.count - 1
        let source = more > 0 ? "\(first.source.title) and \(more) more" : first.source.title
        return ([source] + [first.note].compactMap(\.self)).joined(separator: " · ")
    }

    /// The change of each person, losses first. A person who keeps one of several grants keeps access.
    public static func between(_ before: [AccessGrant], _ after: [AccessGrant]) -> [AccessChange] {
        let old = Dictionary(grouping: before, by: \.person.id)
        let new = Dictionary(grouping: after, by: \.person.id)
        return Set(old.keys).union(new.keys).compactMap { id -> AccessChange? in
            let had = strongest(old[id] ?? [])
            let has = strongest(new[id] ?? [])
            guard let person = (has.first ?? had.first)?.person else { return nil }
            let effect: Effect = switch (had.first?.role, has.first?.role) {
            case (_, nil): .loses
            case (nil, _): .gains
            case (let from?, let to?): from == to ? .keeps : .changes(from: from, to: to)
            }
            return AccessChange(person: person, effect: effect, grants: has.isEmpty ? had : has)
        }
        .sorted {
            if $0.effect.order != $1.effect.order { return $0.effect.order < $1.effect.order }
            let names = $0.person.name.localizedStandardCompare($1.person.name)
            return names == .orderedSame ? $0.id < $1.id : names == .orderedAscending
        }
    }

    private static func strongest(_ grants: [AccessGrant]) -> [AccessGrant] {
        grants.enumerated()
            .sorted { $0.element.role == $1.element.role ? $0.offset < $1.offset : $0.element.role > $1.element.role }
            .map(\.element)
    }
}

extension VaultPeople {
    /// The synced access of the other people to anything in the vault.
    public func grants(vaultName: String) -> [AccessGrant] {
        others.map { person in
            AccessGrant(
                person: AccessPerson(id: person.accountID, name: person.displayName),
                role: person.role == .owner ? .owner : .edit,
                source: .vault(name: vaultName), note: person.stateNote
            )
        }
    }
}
