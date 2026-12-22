import ApassyMacKit
import SwiftUI

struct UseExistingBody: View {
    let model: QuestionsModel
    let question: Question
    @Binding var selected: QuestionItem?
    @State private var query = ""
    @State private var items: [QuestionItem] = []
    @State private var loadState = LoadState.loading

    private enum LoadState { case loading, available, failed }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            Text(verbatim: prompt).font(.system(size: 14)).foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
            TextField("Search credentials", text: $query)
                .textFieldStyle(.roundedBorder)
            if items.isEmpty {
                switch loadState {
                case .loading:
                    ProgressView().controlSize(.small).accessibilityLabel("Loading credentials")
                case .available:
                    Text("No matching credentials.").font(.system(size: 14)).foregroundStyle(R9.mut)
                case .failed:
                    Text("Apassy could not load credentials.").font(.system(size: 14)).foregroundStyle(R9.warn)
                }
            } else {
                ScrollView {
                    VStack(spacing: DS.s1) {
                        ForEach(items) { item in
                            let chosen = selected?.id == item.id
                            Button { selected = item } label: {
                                HStack(spacing: DS.s2) {
                                    Tile(icon: "key-round", size: 32)
                                    VStack(alignment: .leading, spacing: DS.s0_5) {
                                        Text(verbatim: item.name).font(.system(size: 14, weight: .medium)).foregroundStyle(R9.fg)
                                        Text(verbatim: item.subtitle).font(.system(size: 12)).foregroundStyle(R9.mut)
                                    }
                                    Spacer(minLength: 0)
                                    if chosen { Icon(name: "check").foregroundStyle(R9.link) }
                                }
                                .padding(.horizontal, DS.s2)
                                .frame(minHeight: R9.rowHeight)
                                .background(
                                    chosen ? R9.selection : .clear,
                                    in: RoundedRectangle(cornerRadius: DS.rLg)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(chosen ? .isSelected : [])
                        }
                    }
                }
                .frame(height: min(CGFloat(items.count) * 48, 192))
            }
        }
        .onChange(of: query) { _, _ in
            selected = nil
            items.removeAll()
            loadState = .loading
        }
        .task(id: query) {
            let search = query
            do {
                try await Task.sleep(for: .milliseconds(200))
                let result = try await model.items(for: question, query: search)
                guard !Task.isCancelled, search == query else { return }
                items = result
                loadState = .available
            } catch {
                guard !Task.isCancelled, search == query else { return }
                loadState = .failed
            }
        }
    }

    private var prompt: String {
        let variables = (question.fields ?? []).compactMap(\.envName).joined(separator: " and ")
        if variables.isEmpty { return "Choose a credential \(question.agent) may use." }
        return "Choose a credential \(question.agent) may use for \(variables)."
    }
}
