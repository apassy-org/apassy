import SwiftUI

/// The technical facts of a request, one tap away.
struct RequestDetails: View {
    let details: [RequestSummary.Detail]
    let remarks: [String]
    @State private var isOpen = false

    var body: some View {
        DisclosureGroup(isExpanded: $isOpen) {
            VStack(alignment: .leading, spacing: 12) {
                ForEach(Array(details.enumerated()), id: \.offset) { _, detail in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: detail.label).font(.footnote).foregroundStyle(R9.mut)
                        Text(verbatim: detail.value).font(.callout).foregroundStyle(R9.fg).textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                }
                ForEach(remarks, id: \.self) { DecisionNote(text: $0) }
            }
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: {
            Text("Details").foregroundStyle(R9.mut).frame(minHeight: 44)
        }
        .disclosureGroupStyle(R9DisclosureStyle())
        .accessibilityIdentifier("request.details")
    }
}
