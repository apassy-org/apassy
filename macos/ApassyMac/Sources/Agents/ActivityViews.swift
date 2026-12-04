import SwiftUI

/// Every run, connect, disconnect, and change of remote access of every Mac of the vault,
/// newest first, by day (egui: Bouncer › Logs).
struct ActivityList: View {
    @Environment(AgentsModel.self) private var model

    var body: some View {
        @Bindable var model = model
        let groups = model.activityGroups
        List(selection: $model.eventSelection) {
            ForEach(groups) { group in
                Section(group.id) {
                    ForEach(group.events) { event in
                        ActivityRow(event: event).tag(event.key)
                    }
                }
            }
            if model.activity?.more == true, model.activityFilter == .all, model.activitySearch.isEmpty {
                Button("Load More") { Task { await model.loadMoreActivity() } }
                    .buttonStyle(.link)
            }
        }
        .overlay {
            if model.activity == nil {
                ProgressView()
            } else if groups.isEmpty {
                if model.activitySearch.isEmpty, model.activityFilter == .all, model.activityAgent == nil {
                    ContentUnavailableView("No Activity", systemImage: "list.bullet.rectangle",
                                           description: Text("Runs, connections, and changes of remote access show here."))
                } else if !model.activitySearch.isEmpty {
                    ContentUnavailableView.search(text: model.activitySearch)
                } else {
                    ContentUnavailableView {
                        Label("No Matching Events", systemImage: "line.3.horizontal.decrease.circle")
                    } actions: {
                        Button("Show All Events") {
                            model.activityFilter = .all
                            model.activityAgent = nil
                        }
                    }
                }
            }
        }
        .listStyle(.inset)
        .environment(\.defaultMinListRowHeight, 40)
        .searchable(text: $model.activitySearch, placement: .toolbar, prompt: "Filter")
        .navigationSubtitle(model.activityAgent ?? "All agents")
        .toolbar {
            ToolbarItem {
                Menu {
                    Picker("Events", selection: $model.activityFilter) {
                        ForEach(AgentsModel.ActivityFilter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Picker("Agent", selection: $model.activityAgent) {
                        Text("All Agents").tag(String?.none)
                        ForEach(model.activityAgents, id: \.self) { Text($0).tag(String?.some($0)) }
                    }
                } label: {
                    Label("Filter", systemImage: model.activityFilter == .all && model.activityAgent == nil
                          ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
                }
                .help("Filter the events")
            }
        }
    }
}

private struct ActivityRow: View {
    let event: ActivityEvent

    var body: some View {
        HStack(spacing: 8) {
            OutcomeMark(mark: event.mark)
            VStack(alignment: .leading, spacing: 2) {
                Text(event.title)
                    .font(event.command.isEmpty || event.connection ? .body : .body.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(event.subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            Text(event.date, format: .dateTime.hour().minute())
                .font(.callout)
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .frame(minHeight: 36)
        .accessibilityElement(children: .combine)
    }
}

extension ActivityEvent {
    /// The command, the credential, or the event ("Connect", "Remote access on").
    var title: String {
        if connection { return [agent, kind].compactMap { $0 }.joined(separator: " · ") }
        if !command.isEmpty { return command }
        return credential ?? kind
    }

    /// "Claude Code · apassy · Allowed by bouncer".
    var subtitle: String {
        var parts: [String] = []
        if !connection, let agent { parts.append(agent) }
        if !command.isEmpty, let credential { parts.append(credential) }
        if !project.isEmpty { parts.append(project) }
        if !thisMac { parts.append(envName) }
        parts.append(outcome)
        return parts.joined(separator: " · ")
    }
}

/// One event: what ran, for whom, and how it ended; a cloud run with its proxied
/// requests (method, host, and status only).
struct ActivityDetailView: View {
    @Environment(AgentsModel.self) private var model
    let event: ActivityEvent

    var body: some View {
        Form {
            Section {
                HStack(spacing: 10) {
                    OutcomeMark(mark: event.mark).font(.title2)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(event.outcome).font(.title3.weight(.semibold))
                        Text(event.date, format: .dateTime.weekday(.wide).day().month(.wide).hour().minute().second())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 2)
            }
            Section {
                LabeledContent("Event", value: event.kind)
                if let agent = event.agent {
                    LabeledContent("Agent") {
                        HStack(spacing: 4) {
                            Text(agent)
                            if event.remoteAgent { Image(systemName: "cloud").help("A remote agent") }
                        }
                    }
                }
                LabeledContent("Mac", value: event.envName)
                if let credential = event.credential {
                    LabeledContent("Credential") {
                        HStack(spacing: 6) {
                            Text(credential)
                            if event.production {
                                Text("Production")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(.red)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .overlay(Capsule().strokeBorder(.red.opacity(0.6)))
                            }
                        }
                    }
                }
                if !event.project.isEmpty {
                    LabeledContent("Project", value: event.project)
                }
            }
            if !event.command.isEmpty {
                Section(event.run ? "Command" : "Request") {
                    Text(event.command)
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if event.relayRun != nil {
                Section {
                    if let requests = model.requests {
                        if requests.isEmpty {
                            Text("No proxied requests. The audit shows them while this Mac's node runs.")
                                .foregroundStyle(.secondary)
                        }
                        ForEach(requests, id: \.self) { request in
                            HStack {
                                Text(AgentsTime.date(request.at), format: .dateTime.hour().minute().second())
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                                Text("\(request.method) \(request.host)").font(.body.monospaced())
                                Spacer()
                                Text(request.result)
                                    .foregroundStyle(request.refused ? .red : .secondary)
                            }
                        }
                    } else {
                        ProgressView().frame(maxWidth: .infinity)
                    }
                } header: {
                    Text("Proxied Requests")
                } footer: {
                    Text("Time, method, host, and status only: never a path, a header, a body, or a value.")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(event.title)
    }
}
