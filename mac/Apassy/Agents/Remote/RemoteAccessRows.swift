import AppKit
import ApassyMacKit
import SwiftUI

/// The switch, the route, its problem and the address of remote access. The Remote page and the
/// Add Agent sheet show the same rows, so both turn access on with the same owner check.
struct RemoteAccessRows: View {
    let model: RemoteModel
    let state: RemoteSnapshot
    let openConnect: () -> Void
    /// Two Touch ID views of one check cancel each other, so only one place shows it.
    var showsOwnerCheck = true

    var body: some View {
        let route = state.shownRoute
        HStack(alignment: .center, spacing: DS.s3) {
            Text("Cloud agents can reach this Mac")
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
                .help("Only while the vault is unlocked. You approve each agent and each run.")
            Spacer(minLength: DS.s2)
            Toggle("Remote access", isOn: Binding(
                get: { state.routeOn },
                set: { on in Task { await model.setEnabled(on, route: state.route == nil ? route : nil) } }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .disabled(model.changing || (!state.routeOn && !state.canEnable(on: route)))
        }
        .modifier(RemoteRow())

        divider
        routeRow(state, route: route).modifier(RemoteRow())

        if state.starting || !state.loaded {
            divider
            HStack(spacing: DS.s2) {
                ProgressView().controlSize(.small)
                Text(state.starting ? "Starting…" : "Checking…")
                    .font(.callout)
                    .foregroundStyle(R9.mut)
            }
            .modifier(RemoteRow())
        } else if let problem = state.problem(on: route) {
            divider
            problemRow(problem).modifier(RemoteRow())
        } else if let note = state.connectNote {
            divider
            connectRow(note, connecting: state.connect?.state == .connecting).modifier(RemoteRow())
        }
        if let address = state.shownAddress {
            divider
            HStack(spacing: DS.s2) {
                Text(address)
                    .textSelection(.enabled)
                    .help("Give this address to a cloud agent.")
                Spacer(minLength: DS.s2)
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(address, forType: .string)
                }
                .fixedSize()
                .accessibilityLabel("Copy address")
            }
            .font(.callout)
            .modifier(RemoteRow())
        }

        if showsOwnerCheck, model.choice == nil, let check = model.ownerCheck {
            divider
            RemoteOwnerCheck(model: model, check: check, title: "Turn on remote access from the internet", action: "Turn On")
                .modifier(RemoteRow())
        }
    }

    private func routeRow(_ state: RemoteSnapshot, route: RemoteSnapshot.Route) -> some View {
        HStack(spacing: DS.s3) {
            Text("Connect through").font(.callout)
            Spacer(minLength: DS.s2)
            if state.connect?.available != true, route == .funnel {
                Text(route.title).font(.callout).foregroundStyle(R9.mut).help(RemoteSnapshot.funnelNeeded)
            } else {
                Picker("Connect through", selection: Binding(
                    get: { route },
                    set: { next in if next != route { Task { await model.choose(next) } } }
                )) {
                    ForEach(RemoteSnapshot.Route.allCases) { choice in
                        Text(choice.title).help(choice == .connect ? RemoteSnapshot.funnelNeeded : "").tag(choice)
                    }
                }
                .labelsHidden()
                .fixedSize()
                .help(route == .connect ? RemoteSnapshot.funnelNeeded : "")
                .disabled(model.changing)
            }
        }
    }

    private func connectRow(_ note: RemoteSnapshot.ConnectNote, connecting: Bool) -> some View {
        HStack(spacing: DS.s2) {
            if connecting, !note.isProblem { ProgressView().controlSize(.small) }
            Text(note.line)
                .font(.callout)
                .foregroundStyle(note.isProblem ? R9.bad : R9.mut)
                .fixedSize(horizontal: false, vertical: true)
                .help(note.help ?? "")
            Spacer(minLength: DS.s2)
            switch note.action {
            case .openSettings: Button("Open Settings…", action: openConnect).fixedSize()
            case .checkAgain: checkAgain.fixedSize()
            case .useFunnel:
                Button("Use Tailscale Funnel") { Task { await model.choose(.funnel) } }
                    .fixedSize()
                    .disabled(model.changing)
            case nil: EmptyView()
            }
        }
    }

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }

    private func problemRow(_ problem: RemoteSnapshot.Problem) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
            Text(problemLine(problem))
                .font(.callout)
                .foregroundStyle(R9.bad)
                .fixedSize(horizontal: false, vertical: true)
                .layoutPriority(1)
            Spacer(minLength: DS.s2)
            problemButton(problem).fixedSize()
        }
    }

    private func problemLine(_ problem: RemoteSnapshot.Problem) -> String {
        switch problem.kind {
        case .notInstalled: "Tailscale is not installed."
        case .notConnected: "Tailscale is not connected."
        case .policy: "Tailscale blocks Funnel."
        case .portTaken: "Port \(String(problem.port ?? 8443)) is in use."
        case .httpsPublic: "Turn off Tailscale Funnel on port 443."
        case .failed: problem.message ?? "Remote access could not start."
        }
    }

    @ViewBuilder
    private func problemButton(_ problem: RemoteSnapshot.Problem) -> some View {
        switch problem.kind {
        case .notInstalled:
            Link("Get Tailscale…", destination: URL(string: "https://tailscale.com/download/mac")!)
        case .policy:
            HStack(spacing: DS.s2) {
                Link("Allow Funnel…", destination: adminURL(problem.link))
                    .help("Opens the Tailscale admin console.")
                checkAgain
            }
        case .portTaken where problem.alternative != nil:
            if let port = problem.alternative {
                Button("Use Port \(String(port))") { Task { await model.retry(port: port) } }
                    .disabled(model.changing)
            }
        default:
            checkAgain
        }
    }

    private var checkAgain: some View {
        Button("Check Again") { Task { await model.retry() } }
            .disabled(model.changing)
    }

    private func adminURL(_ link: String?) -> URL {
        if let link, let url = URL(string: link), url.scheme == "https",
           ["login.tailscale.com", "tailscale.com"].contains(url.host) {
            return url
        }
        return URL(string: "https://login.tailscale.com/admin/acls/file")!
    }
}

private extension RemoteSnapshot.Route {
    var title: String {
        switch self {
        case .connect: "Apassy Connect"
        case .funnel: "Tailscale Funnel"
        }
    }
}

struct RemoteOwnerCheck: View {
    let model: RemoteModel
    let check: OwnerCheck
    let title: String
    let action: String

    var body: some View {
        switch check.method {
        case .touchID:
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: title, simulated: model.simulated)
                OwnerCheckStrip(check: check, model: model, title: title)
            }
        case .passphrase:
            VStack(alignment: .leading, spacing: DS.s1) {
                Text(title).font(.callout.weight(.semibold))
                PassphraseRow(action: action, check: check, model: model).id(check.checkID)
            }
        case .unknown:
            Button("Cancel", role: .cancel) {
                Task { await model.cancel(checkID: check.checkID) }
            }
        }
    }
}

struct RemoteRow: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s2)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
    }
}
