import ApassyMacKit
import SwiftUI

/// The card of a run and of an access request, above the answers: the effect, who gets which key
/// for which place, the words of the agent, the command, and the details.
struct RequestSummaryView: View {
    let summary: RequestSummary
    /// The name of the other Mac. Nil for a request on this Mac.
    let device: String?
    let queue: String?
    let deadline: Date?
    let later: (() -> Void)?
    /// What the owner must know before the answer, such as an answer that nobody confirmed.
    var warnings: [String] = []
    var detailsInitiallyOpen = false
    /// Says which target the owner did not see yet, or nil when the card showed all of them.
    var unseen: (Target?) -> Void = { _ in }

    /// What the card can hide behind a button or below its scroll area.
    enum Target {
        case hosts, command
    }

    @State private var showsAllHosts = false
    @State private var sawHosts = false
    @State private var sawCommand = false

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 0) {
                R9RequestPanelHeader(device: device, queue: queue, deadline: deadline, later: later, isPlain: true)
                RequestHero(headline: summary.headline, why: summary.why, tone: summary.tone)
            }
            .background(summary.tone.surface)
            .overlay(alignment: .bottom) { if summary.tone == .calm { R9RequestDivider() } }

            VStack(alignment: .leading, spacing: 14) {
                RequestParties(summary: summary, showsAllHosts: $showsAllHosts) { sawHosts = true }
                if !warnings.isEmpty {
                    R9RequestAlarm(title: "Check this request", text: warnings.joined(separator: "\n"))
                }
                if !summary.purpose.isEmpty { RequestWords(label: summary.purposeLabel, text: summary.purpose) }
                if !summary.note.isEmpty { RequestWords(text: summary.note) }
                if let command = summary.command {
                    R9RequestCommand(command: command) { sawCommand = true }
                }
                RequestDetails(details: summary.details, remarks: summary.remarks, isOpen: detailsInitiallyOpen)
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s4)
        }
        .onChange(of: hidden, initial: true) { _, hidden in unseen(hidden) }
    }

    private var hidden: Target? {
        if !sawHosts, summary.hosts.count > RequestParties.visibleHosts { return .hosts }
        return !sawCommand && summary.command != nil ? .command : nil
    }
}
