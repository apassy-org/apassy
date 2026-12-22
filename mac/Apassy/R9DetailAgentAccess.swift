import ApassyMacKit
import SwiftUI

/// What agents may do with the item: the owner's setting, saved answers, and access grants.
struct R9DetailAgentAccess: View {
    let item: ItemDetails
    let session: SessionModel

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @State private var isExpanded = false
    @State private var grants: Grants?
    @State private var expiries = 0

    private struct Grants: Equatable {
        let context: ScopedAgentAccessSection.Context
        /// Nil when the read failed.
        let count: Int?
    }

    private struct Read: Equatable {
        let context: ScopedAgentAccessSection.Context?
        let event: Int
        let expiries: Int
        // The open section can revoke a grant, so closing it reads the count again.
        let isExpanded: Bool
    }

    private var actions: ApassyMacKit.ItemActions? {
        model?.actions.flatMap { $0.id == item.id && $0.revision == item.revision ? $0 : nil }
    }

    private var context: ScopedAgentAccessSection.Context? {
        guard session.canInteractWithDetail, session.selection == item.id,
              let vault = session.session?.vault else { return nil }
        return .init(vault: vault.path, item: item.id)
    }

    var body: some View {
        let read = Read(
            context: context, event: session.accessGrantsRevision, expiries: expiries, isExpanded: isExpanded
        )
        VStack(alignment: .leading, spacing: 0) {
            R9DetailDisclosure(
                icon: "shield-check", title: "Agent access", subtitle: summary, isExpanded: $isExpanded
            ) {
                if let actions, let model { ItemAnswersSection(actions: actions, model: model) }
                if let context {
                    ScopedAgentAccessSection(context: context, session: session)
                        .id(context)
                }
            }
            // Outside the section: closing it must not hide an owner check that waits.
            ItemActionStatus(item: item, place: .agentAccess)
        }
        .task(id: read) { await load(read) }
        .onChange(of: item.id) { isExpanded = false }
    }

    private var summary: String {
        var parts: [String] = []
        if item.archived {
            parts.append("Agents cannot use an archived credential")
        } else if let actions {
            if actions.review != nil {
                parts.append("Waits for your review")
            } else if actions.alwaysAsk {
                parts.append("Ask every time")
            } else {
                parts.append("Follows your agent policy")
            }
            if !actions.answers.isEmpty {
                parts.append(actions.answers.count == 1 ? "1 saved answer" : "\(actions.answers.count) saved answers")
            }
        }
        // The open section lists the grants itself.
        if !isExpanded, let grants, grants.context == context {
            switch grants.count {
            case nil: parts.append("Access grants unavailable")
            case 0?: break
            case 1?: parts.append("1 access grant")
            case let count?: parts.append("\(count) access grants")
            }
        }
        return parts.joined(separator: " · ")
    }

    private func load(_ read: Read) async {
        guard let context = read.context else {
            grants = nil
            return
        }
        do {
            let entries = try await session.core.scopedAccessGrants(item: context.item)
            guard !Task.isCancelled, context == self.context else { return }
            grants = Grants(context: context, count: entries.count)
            guard let expiry = entries.compactMap(\.expiresAt).min() else { return }
            let delay = TimeInterval(expiry) - Date().timeIntervalSince1970
            // An expired grant that the core still lists must not start a read loop.
            guard delay > 0 else { return }
            try await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled, context == self.context else { return }
            expiries &+= 1
        } catch {
            guard !Task.isCancelled, context == self.context else { return }
            grants = Grants(context: context, count: nil)
        }
    }
}
