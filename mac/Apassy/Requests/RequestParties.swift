import ApassyMacKit
import SwiftUI

/// Who gets which key for which place, in three columns that keep their order on every card.
struct RequestParties: View {
    let summary: RequestSummary
    /// How many hosts a card shows at once. The owner opens a longer list.
    static let visibleHosts = 4

    @Binding var showsAllHosts: Bool
    var hostsWereSeen: () -> Void = {}

    private var folds: Bool { summary.hosts.count > Self.visibleHosts }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            HStack(alignment: .top, spacing: DS.s3) {
                column(marks: [.agent(summary.agent)], names: [summary.agent], note: summary.agentNote)
                column(
                    marks: summary.credentials.prefix(3).map { .credential($0) },
                    names: summary.credentials, note: summary.credentialNote, isAlarming: summary.isCredentialRisk
                )
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    column(marks: [.destination], names: hostNames, note: summary.hostNote)
                    if folds {
                        Button(showsAllHosts ? "Hide list" : "Show all \(summary.hosts.count)") {
                            showsAllHosts.toggle()
                        }
                        .buttonStyle(.link)
                        .foregroundStyle(R9.link)
                        .font(.system(size: 13))
                    }
                }
            }
            if folds, showsAllHosts {
                RequestScrollBox(maxHeight: 132, hint: "Scroll to see every host.", endWasSeen: hostsWereSeen) {
                    VStack(alignment: .leading, spacing: DS.s1) {
                        ForEach(summary.hosts, id: \.self) { host in
                            Text(verbatim: host)
                                .font(.system(size: 13, design: .monospaced))
                                .foregroundStyle(R9.fg)
                                .textSelection(.enabled)
                        }
                    }
                }
            }
        }
    }

    private var hostNames: [String] {
        if summary.hosts.isEmpty { return ["No host named"] }
        let shown = folds ? Array(summary.hosts.prefix(Self.visibleHosts - 1)) : summary.hosts
        // A long host breaks after a dot, not inside a word.
        return shown.map { $0.replacing(".", with: ".\u{200B}") }
    }

    private func column(
        marks: [RequestMark.Subject], names: [String], note: String, isAlarming: Bool = false
    ) -> some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            HStack(spacing: -DS.s2) {
                ForEach(Array(marks.enumerated()), id: \.offset) { index, mark in
                    RequestMark(subject: mark)
                        .background(
                            R9.panel, in: RoundedRectangle(cornerRadius: 12, style: .continuous).inset(by: -2)
                        )
                        .zIndex(Double(index))
                }
            }
            VStack(alignment: .leading, spacing: 1) {
                ForEach(Array(names.enumerated()), id: \.offset) { _, name in
                    Text(verbatim: name)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(R9.fg)
                }
                if !note.isEmpty {
                    Text(verbatim: note)
                        .font(.system(size: 12))
                        .foregroundStyle(isAlarming ? (summary.tone == .danger ? R9.bad : R9.warn) : R9.mut)
                        .help(note)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
