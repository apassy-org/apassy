// apassy-browser-guard: the caller check of browser requests, and the browser
// host's check of the app on browser.sock (docs/contracts/browser-v1.md, section 9).
//
// The crate forbids unsafe Rust, so the audit token and code signing checks run
// here. The guard is Apassy.app/Contents/MacOS/apassy-browser-guard. It answers
// one check and exits: "ok" on standard output and status 0, or status 1 with no
// output. Unsafe switches answer "unsafe-switch <bounded JSON>\n" with status 2.
// The process that set the switch already knows it; this reveals nothing about
// the vault. A refusal that the owner can fix answers one fixed line with status
// 3 (`Remedy`): "restart-browser <name>\n", with a name from `knownBrowsers`, or
// "move-app\n". It reads no request and has no development override. The test
// build adds self-test modes (APASSY_BROWSER_GUARD_SELFTEST) that never answer
// "ok", and a test requirement (APASSY_BROWSER_GUARD_TEST_REQUIREMENT).
//
// The browser gives the native messaging host the origin of the extension as an
// argument. Any local process can start the host with that argument, so the
// argument proves nothing. The guard proves the chain from the operating system:
//
//   browser-parent  The signed apassy-browser-host starts the guard before it
//                   passes a passkey or code request to the app.
//                   1. The parent of the guard is apassy-browser-host of the
//                      same Apassy.app, signed by the team of the guard.
//                   2. The parent of that host is a known browser, signed by
//                      its own Developer ID team (`knownBrowsers`), started
//                      without a switch of `unsafeSwitches`.
//
//   socket-peer     The Apassy app starts the guard with the accepted
//                   connection of browser.sock as standard input.
//                   1. The parent of the guard is the Apassy app that contains
//                      the guard, signed by the team of the guard.
//                   2. The peer of the socket (LOCAL_PEERTOKEN) is
//                      apassy-browser-host of the same Apassy.app.
//                   3. The parent of that host is a known browser, started
//                      without a switch of `unsafeSwitches`.
//
//   socket-server   The signed apassy-browser-host starts the guard with its
//                   connection to browser.sock as standard input, before it
//                   writes any request (login lists and status too) or reads
//                   any answer.
//                   1. The parent of the guard is apassy-browser-host of the
//                      same Apassy.app, signed by the team of the guard, of
//                      this user.
//                   2. The peer of that connection (LOCAL_PEERTOKEN) is the
//                      Apassy app of the same Apassy.app: signed
//                      `com.wydrox.apassy` by the team of the guard, main
//                      executable Contents/MacOS/apassy, of this user.
//                   3. Both are read again after the checks.
//
// Each process is named by its audit token, not by a process ID from a request.
// A token holds the pid version, so a reused pid has another token. After the
// checks the guard reads each token again and compares: a process that exited,
// changed its image, or got a new parent fails the check.
//
// A signed browser is not enough. Started with `--load-extension` or
// `--disable-extensions-except`, Helium runs an unpacked extension from any
// folder. An unpacked copy with the public key of the store extension has the
// same ID, so the browser gives the host the expected origin. A
// `--remote-debugging-*` switch lets another process drive the browser. So the
// guard reads the arguments of the browser from the kernel
// (`KERN_PROCARGS2`, not the text of `ps`), refuses these switches in each
// form, and refuses arguments it cannot read or parse.
//
// The team of the guard comes from its own signature. An unsigned or ad hoc
// guard has no team and refuses every check.

import Darwin
import Foundation
import Security

/// The Apassy app and its browser host.
let appIdentifier = "com.wydrox.apassy"
let hostIdentifier = "com.wydrox.apassy.browser-host"
let appExecutableInApp = "/Contents/MacOS/apassy"
let hostExecutableInApp = "/Contents/MacOS/apassy-browser-host"
let guardExecutableInApp = "/Contents/MacOS/apassy-browser-guard"

/// A browser that may start the host.
struct KnownBrowser {
    /// The name in messages to the owner: ASCII letters, digits and single
    /// spaces, at most 32 bytes (src/browser/caller.rs refuses other names).
    let name: String
    /// The signing identifier of its main program.
    let identifier: String
    /// The team of its Developer ID certificate.
    let team: String
    /// Its default data folder under ~/Library/Application Support, the `dir` of
    /// the same browser in src/browser/install.rs.
    let profileRoot: String
}

/// Each entry comes from the signature of the official build, not from a list
/// on the web. Add a browser only after `codesign -d -r- <app>` on its official
/// download shows a Developer ID designated requirement with this identifier
/// and team.
///
/// - Helium: /Applications/Helium.app, checked 2026-10-09. "Developer ID
///   Application: imput LLC (S4Q33XPHB4)", designated requirement
///   `identifier "net.imput.helium" and anchor apple generic and certificate
///   1[field.1.2.840.113635.100.6.2.6] and certificate
///   leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] =
///   S4Q33XPHB4`.
/// - Google Chrome (stable only): official disk image
///   https://dl.google.com/chrome/mac/universal/stable/googlechrome.dmg,
///   SHA-256 88257ad17f1bda730f2a0600e1c7b9155bff2ae5ff9500386f5d4734bb411d55,
///   version 155.0.8059.40, checked 2026-10-09. "Developer ID Application:
///   Google LLC (EQHXZ8M8AV)", notarized. Each entry requires the same
///   certificate chain as Helium.
/// - Google Chrome Beta, Dev and Canary: the designated requirement of that same
///   stable build admits `com.google.Chrome.beta`, `com.google.Chrome.dev` and
///   `com.google.Chrome.canary` with team EQHXZ8M8AV. Each channel has its own
///   entry; no entry is a prefix or a wildcard. Checked again on 2026-12-02 from
///   the official images under https://dl.google.com/chrome/mac/universal/
///   (beta 159.0.8154.33, dev 160.0.8171.0, canary 161.0.8196.0): each app has
///   that identifier, "Developer ID Application: Google LLC (EQHXZ8M8AV)", and is
///   notarized.
///
/// Checked on 2026-12-02 from each vendor's download, mounted read-only and never
/// opened (`codesign -dv`, `codesign -d -r-`, `spctl --assess`: each is accepted
/// as a notarized Developer ID app):
/// - Brave: https://laptop-updates.brave.com/latest/osx (Brave-Browser.dmg,
///   SHA-256 cd74111e19714be8ab651111fa239f80be1134fcb2a3f2e74f86f2415f9bdddf,
///   version 158.1.100.59). "Developer ID Application: Brave Software, Inc.
///   (KL8N8XSYF4)", identifier `com.brave.Browser`.
/// - Microsoft Edge: https://go.microsoft.com/fwlink/?linkid=2093504
///   (MicrosoftEdge-158.0.4370.45.pkg, SHA-256
///   b042770ef89cc6b6bd85c967d64100b331deb7cdd6ef0d7c3f8c6eef10306231, signed
///   "Developer ID Installer: Microsoft Corporation (UBF8T346G9)"). The app is
///   "Developer ID Application: Microsoft Corporation (UBF8T346G9)", identifier
///   `com.microsoft.edgemac`.
/// - Arc: https://releases.arc.net/release/Arc-latest.dmg (Arc-1.175.0-91669.dmg,
///   SHA-256 90dcee76c6cdecf059d32f8a6643db3865de57a2e3171ca511b6aa74b6319db2).
///   "Developer ID Application: The Browser Company of New York Inc.
///   (S6N382Y83G)", identifier `company.thebrowser.Browser`. Its own designated
///   requirement also admits a Mac App Store signature; the guard does not use it
///   and requires the Developer ID chain with this team, as for each entry.
/// - Vivaldi: https://downloads.vivaldi.com/stable/Vivaldi.8.3.4191.52.universal.dmg
///   (SHA-256 cb400a076528e06e52b6a9cefc330e2555ec01300e6cd4830defd47dcf04ec46).
///   "Developer ID Application: Vivaldi Technologies AS (4XF3XNRN6Y)", identifier
///   `com.vivaldi.Vivaldi`.
///
/// Not in the list: Chromium. Its official snapshot build
/// (commondatastorage.googleapis.com/chromium-browser-snapshots, checked
/// 2026-12-02, revision 1760233) is signed ad hoc, with the identifier `Chromium`
/// and no team, so no signature can tell it from any other program. Apassy does not
/// connect Chromium on macOS (src/browser/install.rs).
///
/// Each entry is on one line: a test in src/browser/caller.rs reads this list and
/// checks that it covers every macOS browser that src/browser/install.rs connects.
let knownBrowsers = [
    KnownBrowser(name: "Helium", identifier: "net.imput.helium", team: "S4Q33XPHB4", profileRoot: "net.imput.helium"),
    KnownBrowser(name: "Google Chrome", identifier: "com.google.Chrome", team: "EQHXZ8M8AV", profileRoot: "Google/Chrome"),
    KnownBrowser(name: "Google Chrome Beta", identifier: "com.google.Chrome.beta", team: "EQHXZ8M8AV", profileRoot: "Google/Chrome Beta"),
    KnownBrowser(name: "Google Chrome Dev", identifier: "com.google.Chrome.dev", team: "EQHXZ8M8AV", profileRoot: "Google/Chrome Dev"),
    KnownBrowser(name: "Google Chrome Canary", identifier: "com.google.Chrome.canary", team: "EQHXZ8M8AV", profileRoot: "Google/Chrome Canary"),
    KnownBrowser(name: "Brave", identifier: "com.brave.Browser", team: "KL8N8XSYF4", profileRoot: "BraveSoftware/Brave-Browser"),
    KnownBrowser(name: "Microsoft Edge", identifier: "com.microsoft.edgemac", team: "UBF8T346G9", profileRoot: "Microsoft Edge"),
    KnownBrowser(name: "Arc", identifier: "company.thebrowser.Browser", team: "S6N382Y83G", profileRoot: "Arc/User Data"),
    KnownBrowser(name: "Vivaldi", identifier: "com.vivaldi.Vivaldi", team: "4XF3XNRN6Y", profileRoot: "Vivaldi"),
]

/// A refusal that the owner can fix. The guard answers its line with status 3. The
/// line is a fixed word and, for a browser, its name from `knownBrowsers`: nothing
/// read from the checked process.
enum Remedy {
    /// The running browser is not the code on its disk: it updated itself and was
    /// not started again.
    case restartBrowser(KnownBrowser)
    /// Signed Apassy code runs from another copy of Apassy.app, or this Apassy.app
    /// runs from an App Translocation folder.
    case moveApp

    var line: String {
        switch self {
        case .restartBrowser(let browser):
            return "restart-browser \(browser.name)\n"
        case .moveApp:
            return "move-app\n"
        }
    }
}

struct Refused: Error {
    let reason: String
    var unsafeSwitch: Bool = false
    var identity: Data? = nil
    var remedy: Remedy? = nil
}

/// A process that passed a check.
struct Checked {
    let pid: pid_t
    let token: audit_token_t
    var identity: Data? = nil
}

// MARK: - Checks

/// The parent of the guard is apassy-browser-host of this app, and its parent
/// is a known browser.
func checkBrowserParent(app: String, team: String) throws {
    let parent = getppid()
    guard parent > 1, let token = auditToken(of: parent), pid(of: token) == parent else {
        throw Refused(reason: "no parent")
    }
    let host = try checkHost(token, app: app, team: team)
    let browser = try checkBrowserOf(host)
    try confirm(host: host, browser: browser)
    guard getppid() == parent else {
        throw Refused(reason: "the parent changed")
    }
    if let identity = browser.identity { throw Refused(reason: "unsafe browser", unsafeSwitch: true, identity: identity) }
}

/// The parent of the guard is the Apassy app, the peer of standard input is
/// apassy-browser-host of this app, and its parent is a known browser.
func checkSocketPeer(app: String, team: String) throws {
    let parent = getppid()
    guard parent > 1, let appToken = auditToken(of: parent), pid(of: appToken) == parent else {
        throw Refused(reason: "no parent")
    }
    let appCode = try guest(appToken)
    try check(appCode, requirement: ownTeamRequirement(appIdentifier, team: team))
    try checkPlace(mainExecutable(appCode), app + appExecutableInApp, "the parent is not this Apassy app")
    let peer = try peerToken(STDIN_FILENO)
    let host = try checkHost(peer, app: app, team: team)
    let browser = try checkBrowserOf(host)
    try confirm(host: host, browser: browser)
    guard getppid() == parent, let again = auditToken(of: parent), same(again, appToken) else {
        throw Refused(reason: "the parent changed")
    }
    if let identity = browser.identity { throw Refused(reason: "unsafe browser", unsafeSwitch: true, identity: identity) }
}

/// The parent of the guard is apassy-browser-host of this app, and the peer of
/// standard input, the host's connection to browser.sock, is the Apassy app of
/// this app, both of this user.
func checkSocketServer(app: String, team: String) throws {
    let parent = getppid()
    guard parent > 1, let hostToken = auditToken(of: parent), pid(of: hostToken) == parent else {
        throw Refused(reason: "no parent")
    }
    try sameUser(hostToken)
    let host = try checkHost(hostToken, app: app, team: team)
    let server = try checkServer(STDIN_FILENO, app: app, team: team, host: parent)
    guard getppid() == parent, let hostAgain = auditToken(of: parent), same(hostAgain, host.token) else {
        throw Refused(reason: "the parent changed")
    }
    try confirmServer(STDIN_FILENO, server)
}

/// The peer of the socket `fd` is the Apassy app of `app`, signed by `team`, of
/// this user. The token comes from the connection itself, never from a pid of a
/// request or a path.
func checkServer(_ fd: Int32, app: String, team: String, host: pid_t) throws -> Checked {
    let token = try peerToken(fd)
    try sameUser(token)
    let server = pid(of: token)
    guard server > 1, server != getpid(), server != host else {
        throw Refused(reason: "the server is not another process")
    }
    let code = try guest(token)
    try check(code, requirement: ownTeamRequirement(appIdentifier, team: team))
    try checkPlace(mainExecutable(code), app + appExecutableInApp, "the server is not this Apassy app")
    let checked = Checked(pid: server, token: token)
    #if APASSY_BROWSER_GUARD_TEST_REQUIREMENT
    testPause()
    #endif
    try confirmServer(fd, checked)
    return checked
}

/// The main executable of checked Apassy code is `expected`, in this Apassy.app.
/// Code that passed the requirement but runs from another place is another copy
/// of Apassy.app, which the owner can fix. A path that cannot be read refuses
/// without a remedy.
func checkPlace(_ executable: String?, _ expected: String, _ reason: String) throws {
    guard let executable else {
        throw Refused(reason: reason)
    }
    guard executable == realPath(expected) else {
        throw Refused(reason: reason, remedy: .moveApp)
    }
}

/// macOS runs a quarantined app that was not moved out of its download or disk
/// image folder from a random, read-only AppTranslocation folder. The path
/// changes at each start, so no browser can name its host.
func checkAppFolder(_ app: String) throws {
    if app.split(separator: "/").contains("AppTranslocation") {
        throw Refused(reason: "Apassy.app runs from App Translocation", remedy: .moveApp)
    }
}

/// The connection still names the same process, and that process has the same
/// token: one that exited or ran another image fails.
func confirmServer(_ fd: Int32, _ server: Checked) throws {
    guard let peerAgain = try? peerToken(fd), same(peerAgain, server.token),
          let again = auditToken(of: server.pid), same(again, server.token)
    else {
        throw Refused(reason: "the server changed during the check")
    }
}

/// The effective and real user of the process of `token` are those of the guard
/// (`audit_token_to_euid` is the second value, `audit_token_to_ruid` the fourth).
func sameUser(_ token: audit_token_t) throws {
    guard getuid() == geteuid(), uid_t(token.val.1) == geteuid(), uid_t(token.val.3) == getuid() else {
        throw Refused(reason: "another user")
    }
}

/// The process of `token` is apassy-browser-host of this app.
func checkHost(_ token: audit_token_t, app: String, team: String) throws -> Checked {
    let code = try guest(token)
    try check(code, requirement: ownTeamRequirement(hostIdentifier, team: team))
    try checkPlace(mainExecutable(code), app + hostExecutableInApp, "the host is not in this Apassy app")
    return Checked(pid: pid(of: token), token: token)
}

/// The parent of `host` is a known browser.
func checkBrowserOf(_ host: Checked) throws -> Checked {
    guard let browser = parentPid(of: host.pid), browser > 1 else {
        throw Refused(reason: "the host has no browser parent")
    }
    return try checkBrowser(browser)
}

/// The process `browser` is a known signed browser, started without an unsafe
/// switch.
func checkBrowser(_ browser: pid_t) throws -> Checked {
    guard let token = auditToken(of: browser), pid(of: token) == browser else {
        throw Refused(reason: "no browser process")
    }
    let code = try guest(token)
    var allowed: KnownBrowser? = nil
    var changed = false
    for known in knownBrowsers {
        let status = SecCodeCheckValidityWithErrors(code, [], try requirement(developerIDRequirement(known)), nil)
        if status == errSecSuccess {
            allowed = known
            break
        }
        changed = changed || changedOnDisk.contains(status)
    }
    guard let allowed else {
        if changed, let updated = browserOnDisk(code) {
            throw Refused(reason: "the browser changed on disk", remedy: .restartBrowser(updated))
        }
        throw Refused(reason: "the browser is not a known signed browser")
    }
    let arguments = try processArguments(of: browser)
    guard let again = auditToken(of: browser), same(again, token) else { throw Refused(reason: "browser changed") }
    var identity: Data? = nil
    if unsafeSwitch(in: arguments) != nil {
        identity = try instanceIdentity(arguments, known: allowed, cwd: browserWorkingDirectory(browser))
    }
    return Checked(pid: browser, token: token, identity: identity)
}

/// Only bounded switch names, never arbitrary argument values or environment.
func instanceIdentity(_ arguments: [String], known: KnownBrowser, cwd: String? = nil) throws -> Data {
    let switches = try effectiveIdentitySwitches(arguments)
    func value(_ key: String) -> String? { switches[key] }
    let root = known.profileRoot
    guard !root.isEmpty else { throw Refused(reason: "unknown profile root") }
    var requested = ((value("user-data-dir") ?? (NSHomeDirectory() + "/Library/Application Support/" + root)) as NSString).expandingTildeInPath
    if !requested.hasPrefix("/") {
        guard let cwd, cwd.hasPrefix("/") else { throw Refused(reason: "relative data folder without browser cwd") }
        requested = (cwd as NSString).appendingPathComponent(requested)
    }
    guard requested.hasPrefix("/"), let canonical = realPath(requested), canonical.utf8.count <= 700 else { throw Refused(reason: "profile cannot be canonicalized") }
    let names = arguments.compactMap { unsafeSwitch(in: [$0]) }
    guard names.count <= 16 else { throw Refused(reason: "too many switches") }
    let port = value("remote-debugging-port")
    let pipe = switches["remote-debugging-pipe"] != nil
    guard !(pipe && port != nil) else { throw Refused(reason: "ambiguous debugging transport") }
    var debugging = pipe ? "pipe" : "none"
    if let port { guard let number = UInt16(port), number > 0, String(number) == port else { throw Refused(reason: "dynamic or invalid debugging port") }; debugging = port }
    let data = try JSONSerialization.data(withJSONObject: ["bundle_id": known.identifier, "team_id": known.team, "profile_dir": canonical, "debugging": debugging, "unsafe_switches": names], options: [.sortedKeys])
    guard data.count <= 1024 else { throw Refused(reason: "identity too long") }
    return data
}

/// Read the browser's cwd from the kernel, never the guard's working directory.
func browserWorkingDirectory(_ browser: pid_t) -> String? {
    var info = proc_vnodepathinfo()
    let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
    guard proc_pidinfo(browser, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
    return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { bytes in
        guard let end = bytes.firstIndex(of: 0), end > 0 else { return nil }
        return String(bytes: bytes[..<end], encoding: .utf8)
    }
}

/// base::CommandLine on POSIX reads case-sensitive -name/--name switches,
/// values only after '=', stops at '--', and keeps the last duplicate value.
/// Refuse ambiguous identity spellings and conflicting duplicates instead of
/// guessing. Detection in unsafeSwitch deliberately remains more conservative.
func effectiveIdentitySwitches(_ arguments: [String]) throws -> [String: String] {
    guard let executable = arguments.first, !executable.isEmpty, !executable.hasPrefix("-") else {
        throw Refused(reason: "ambiguous executable argument")
    }
    let keys = ["user-data-dir", "remote-debugging-port", "remote-debugging-pipe"]
    var result: [String: String] = [:]
    for raw in arguments.dropFirst() {
        // base::CommandLine trims ASCII whitespace around every argv element.
        let argument = raw.trimmingCharacters(in: CharacterSet(charactersIn: " \t\n\r\u{000B}\u{000C}"))
        if argument == "--" { break }
        guard argument.hasPrefix("-") else { continue }
        let parts = argument.drop { $0 == "-" }.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard let first = parts.first, keys.contains(first.lowercased()) else { continue }
        let key = String(first)
        guard keys.contains(key), argument.hasPrefix("--\(key)") || argument.hasPrefix("-\(key)") else {
            throw Refused(reason: "ambiguous identity switch")
        }
        let prefix = argument.prefix { $0 != "=" }
        guard prefix == "-\(key)" || prefix == "--\(key)" else { throw Refused(reason: "ambiguous identity switch") }
        guard key == "remote-debugging-pipe" || (parts.count == 2 && !parts[1].isEmpty) else {
            throw Refused(reason: "identity switch requires an equals value")
        }
        let value = parts.count == 2 ? String(parts[1]) : ""
        if let old = result[key], old != value { throw Refused(reason: "conflicting identity switches") }
        result[key] = value
    }
    return result
}

/// The arguments of the process `pid` have no unsafe switch. The token is read
/// again after the arguments, so the arguments belong to the checked process.
func checkArguments(of pid: pid_t, token: audit_token_t) throws {
    let arguments = try processArguments(of: pid)
    guard let again = auditToken(of: pid), same(again, token) else {
        throw Refused(reason: "the browser changed during the check")
    }
    if let name = unsafeSwitch(in: arguments) {
        throw Refused(reason: "the browser runs with --\(name)", unsafeSwitch: true)
    }
}

/// After the signature checks: the host is the same process, its parent is
/// still the browser, and the browser is the same process.
func confirm(host: Checked, browser: Checked) throws {
    guard let hostAgain = auditToken(of: host.pid), same(hostAgain, host.token),
          parentPid(of: host.pid) == browser.pid,
          let browserAgain = auditToken(of: browser.pid), same(browserAgain, browser.token)
    else {
        throw Refused(reason: "a process changed during the check")
    }
}

// MARK: - Browser arguments

/// Switches that run extension code from a folder, or let another process
/// drive the browser. A switch counts with any value, after `=` or as the next
/// argument, with any number of leading dashes, without regard to case.
let unsafeSwitches = ["load-extension", "disable-extensions-except"]
/// Every switch that starts with one of these, like `--remote-debugging-port`
/// and `--remote-debugging-pipe`.
let unsafeSwitchPrefixes = ["remote-debugging"]

/// The largest `kern.argmax` that the guard reads. macOS has 1 MiB.
let maxArgumentBuffer = 4 << 20
/// A browser started by the owner has a few arguments. More is refused.
let maxArgumentCount = 256
/// The bytes of the executable path and all arguments, with their terminators.
let maxArgumentBytes = 64 << 10

/// The arguments of the process `pid` from the kernel (`KERN_PROCARGS2`), with
/// `argv[0]`. A process that is gone, of another user, or with arguments that do
/// not parse, is refused.
func processArguments(of pid: pid_t) throws -> [String] {
    var argmax: Int32 = 0
    var size = MemoryLayout<Int32>.size
    var argmaxName: [Int32] = [CTL_KERN, KERN_ARGMAX]
    guard sysctl(&argmaxName, u_int(argmaxName.count), &argmax, &size, nil, 0) == 0,
          size == MemoryLayout<Int32>.size, argmax > 0, Int(argmax) <= maxArgumentBuffer
    else {
        throw Refused(reason: "no argument limit")
    }
    var buffer = [UInt8](repeating: 0, count: Int(argmax))
    var length = buffer.count
    var name: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    let status = buffer.withUnsafeMutableBytes { bytes in
        sysctl(&name, u_int(name.count), bytes.baseAddress, &length, nil, 0)
    }
    guard status == 0, length > 0, length <= buffer.count else {
        throw Refused(reason: "no arguments of the browser")
    }
    return try parseProcessArguments(Array(buffer[..<length]))
}

/// The arguments in a `KERN_PROCARGS2` buffer: `argc` (32 bits, the byte order
/// of the Mac), the executable path, padding zeros, then `argc` strings that each
/// end with a zero. The environment after them is not read.
///
/// Padding and an empty `argv[0]` look the same, so a parse may shift by one
/// string. The caller checks every string it gets, `argv[0]` too, so a shift
/// checks more, never less.
func parseProcessArguments(_ bytes: [UInt8]) throws -> [String] {
    let start = MemoryLayout<Int32>.size
    guard bytes.count > start else {
        throw Refused(reason: "malformed arguments")
    }
    let argc = bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
    guard argc >= 1, argc <= maxArgumentCount else {
        throw Refused(reason: "malformed arguments")
    }
    // Nothing after this limit is read, so a longer argument area is refused.
    let limit = min(bytes.count, start + maxArgumentBytes)
    guard bytes[start] != 0, let pathEnd = bytes[start..<limit].firstIndex(of: 0) else {
        throw Refused(reason: "malformed or long arguments")
    }
    var index = pathEnd
    while index < limit, bytes[index] == 0 {
        index += 1
    }
    var arguments: [String] = []
    for _ in 0..<argc {
        guard index < limit, let end = bytes[index..<limit].firstIndex(of: 0),
              let argument = String(bytes: bytes[index..<end], encoding: .utf8)
        else {
            throw Refused(reason: "malformed or long arguments")
        }
        arguments.append(argument)
        index = end + 1
    }
    return arguments
}

/// The name of the first unsafe switch in `arguments`, or nil.
///
/// Chromium reads `-name` and `--name`, with the value after `=`; a value in the
/// next argument does not count for Chromium, but the name alone is refused here.
/// The guard also strips more dashes, ignores case, and checks the arguments
/// after `--`, so it refuses more than Chromium reads.
func unsafeSwitch(in arguments: [String]) -> String? {
    for raw in arguments {
        let argument = raw.trimmingCharacters(in: CharacterSet(charactersIn: " \t\n\r\u{000B}\u{000C}"))
        guard argument.hasPrefix("-") else { continue }
        let name = argument.drop { $0 == "-" }.prefix { $0 != "=" }.lowercased()
        if unsafeSwitches.contains(name) || unsafeSwitchPrefixes.contains(where: { name.hasPrefix($0) }) {
            return name
        }
    }
    return nil
}

// MARK: - Requirements

/// Code of this team with this identifier, like native/ApassyHelper/Caller.swift.
func ownTeamRequirement(_ identifier: String, team: String) -> String {
    #if APASSY_BROWSER_GUARD_TEST_REQUIREMENT
    if let text = testRequirement(identifier) { return text }
    #endif
    return "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
}

/// A Developer ID application of the browser vendor.
func developerIDRequirement(_ browser: KnownBrowser) -> String {
    #if APASSY_BROWSER_GUARD_TEST_REQUIREMENT
    if let text = testRequirement(browser.identifier) { return text }
    #endif
    return "anchor apple generic and identifier \"\(browser.identifier)\""
        + " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
        + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        + " and certificate leaf[subject.OU] = \"\(browser.team)\""
}

#if APASSY_BROWSER_GUARD_TEST_REQUIREMENT
/// Only the test build (`-D APASSY_BROWSER_GUARD_TEST_REQUIREMENT`,
/// tests/browser_passkeys.rs) has this override. With
/// APASSY_BROWSER_GUARD_TEST_REQUIREMENT=identifier-only every requirement is its
/// identifier alone, so ad hoc test code reaches the checks after the requirement.
/// scripts/build-app.sh refuses a guard that contains this name.
func testRequirement(_ identifier: String) -> String? {
    guard ProcessInfo.processInfo.environment["APASSY_BROWSER_GUARD_TEST_REQUIREMENT"] == "identifier-only" else {
        return nil
    }
    return "identifier \"\(identifier)\""
}

/// Test build only: with APASSY_BROWSER_GUARD_TEST_PAUSE=<folder>, the guard makes
/// <folder>/paused before it reads the checked process again, and waits up to 10 s
/// for <folder>/resume. A test ends the process in that time.
func testPause() {
    guard let folder = ProcessInfo.processInfo.environment["APASSY_BROWSER_GUARD_TEST_PAUSE"] else {
        return
    }
    _ = FileManager.default.createFile(atPath: folder + "/paused", contents: nil)
    let deadline = Date().addingTimeInterval(10)
    while !FileManager.default.fileExists(atPath: folder + "/resume"), Date() < deadline {
        usleep(10_000)
    }
}
#endif

func requirement(_ text: String) throws -> SecRequirement {
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else {
        throw Refused(reason: "no requirement")
    }
    return requirement
}

func check(_ code: SecCode, requirement text: String) throws {
    guard SecCodeCheckValidityWithErrors(code, [], try requirement(text), nil) == errSecSuccess else {
        throw Refused(reason: "the code does not satisfy the requirement")
    }
}

/// Statuses of the check of running code when the code on its disk is not the
/// running code: the executable, its Info.plist or its sealed resources changed
/// after the start, as when a browser updates itself and runs on. A replaced
/// executable gives errSecCSStaticCodeChanged. A changed Info.plist alone gives
/// errSecCSInfoPlistFailed, but the code on disk then fails too, so the refusal
/// has no name. When the old code was deleted, the process has no code and the
/// refusal has no name either.
///
/// The check stays strict. SecCodeCheckValidity on running code reads the code
/// on disk at the path of the process and compares its hash with the kernel's,
/// so an updated browser fails until it starts again. The public API has no
/// check of a requirement against the signature that the kernel holds for the
/// process: kSecGuestAttributeDynamicCode is code that the caller supplies, and
/// SecTaskCopySigningIdentifier gives an identifier without its certificate
/// chain. The private SecTaskValidateForRequirement is not used.
let changedOnDisk: Set<OSStatus> = [
    errSecCSStaticCodeChanged, errSecCSInfoPlistFailed, errSecCSResourcesInvalid,
    errSecCSResourcesNotFound, errSecCSResourcesNotSealed, errSecCSBadResource,
    errSecCSResourceDirectoryFailed, errSecCSBadNestedCode, errSecCSBadFrameworkVersion,
]

/// The known browser that is now on disk at the place of the running `code`,
/// with its resources not checked. Only for the name in the refusal: the browser
/// check itself has already failed.
func browserOnDisk(_ code: SecCode) -> KnownBrowser? {
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
        return nil
    }
    let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
    return knownBrowsers.first { known in
        guard let browserRequirement = try? requirement(developerIDRequirement(known)) else {
            return false
        }
        return SecStaticCodeCheckValidityWithErrors(staticCode, flags, browserRequirement, nil) == errSecSuccess
    }
}

// MARK: - Own signature

/// The team and the containing app of this guard.
func ownApp() throws -> (team: String, app: String) {
    var own: SecCode?
    var ownStatic: SecStaticCode?
    guard SecCodeCopySelf([], &own) == errSecSuccess, let own,
          SecCodeCheckValidity(own, [], nil) == errSecSuccess,
          SecCodeCopyStaticCode(own, [], &ownStatic) == errSecSuccess, let ownStatic
    else {
        throw Refused(reason: "no valid own signature")
    }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(ownStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let fields = info as? [String: Any],
          let team = fields[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty,
          let executable = fields[kSecCodeInfoMainExecutable as String] as? URL,
          let resolved = realPath(executable.path), resolved.hasSuffix(guardExecutableInApp)
    else {
        throw Refused(reason: "the guard has no team or is not in Apassy.app")
    }
    let app = String(resolved.dropLast(guardExecutableInApp.count))
    guard app.hasSuffix(".app") else {
        throw Refused(reason: "the guard is not in Apassy.app")
    }
    try checkAppFolder(app)
    return (team, app)
}

// MARK: - Processes

/// The running code of the process with this audit token.
func guest(_ token: audit_token_t) throws -> SecCode {
    var token = token
    let data = withUnsafeBytes(of: &token) { Data($0) }
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: data] as CFDictionary, [], &code) == errSecSuccess,
          let code
    else {
        throw Refused(reason: "no code for the process")
    }
    return code
}

/// The path of the main executable of `code`, with symlinks resolved.
func mainExecutable(_ code: SecCode) -> String? {
    var staticCode: SecStaticCode?
    var info: CFDictionary?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
          SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let fields = info as? [String: Any],
          let executable = fields[kSecCodeInfoMainExecutable as String] as? URL
    else {
        return nil
    }
    return realPath(executable.path)
}

/// The audit token of the process `pid`, or nil.
func auditToken(of pid: pid_t) -> audit_token_t? {
    var name = mach_port_name_t(MACH_PORT_NULL)
    guard task_name_for_pid(mach_task_self_, pid, &name) == KERN_SUCCESS else {
        return nil
    }
    defer { mach_port_deallocate(mach_task_self_, name) }
    var token = audit_token_t()
    var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
    let status = withUnsafeMutablePointer(to: &token) { pointer in
        pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(name, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
        }
    }
    return status == KERN_SUCCESS ? token : nil
}

/// The audit token of the peer of the Unix socket `fd`.
func peerToken(_ fd: Int32) throws -> audit_token_t {
    var status = stat()
    guard fstat(fd, &status) == 0, (status.st_mode & S_IFMT) == S_IFSOCK else {
        throw Refused(reason: "standard input is not a socket")
    }
    var token = audit_token_t()
    var length = socklen_t(MemoryLayout<audit_token_t>.size)
    guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
          length == socklen_t(MemoryLayout<audit_token_t>.size)
    else {
        throw Refused(reason: "no peer token")
    }
    return token
}

/// The process ID in an audit token (`audit_token_to_pid`: the sixth value).
func pid(of token: audit_token_t) -> pid_t {
    pid_t(bitPattern: token.val.5)
}

/// The parent of the process `pid`, from the kernel.
func parentPid(of pid: pid_t) -> pid_t? {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0,
          size == MemoryLayout<kinfo_proc>.stride, info.kp_proc.p_pid == pid
    else {
        return nil
    }
    return info.kp_eproc.e_ppid
}

func same(_ one: audit_token_t, _ other: audit_token_t) -> Bool {
    var one = one
    var other = other
    return withUnsafeBytes(of: &one) { first in
        withUnsafeBytes(of: &other) { second in first.elementsEqual(second) }
    }
}

/// The path with all symlinks resolved, or nil when it does not exist.
func realPath(_ path: String) -> String? {
    guard let resolved = realpath(path, nil) else {
        return nil
    }
    defer { free(resolved) }
    return String(cString: resolved)
}

// MARK: - Main

#if APASSY_BROWSER_GUARD_SELFTEST
// Only the test build (`-D APASSY_BROWSER_GUARD_SELFTEST`, tests/browser_passkeys.rs)
// has these modes. They check one part of the guard and answer `allowed` or
// `refused`, never `ok`, and they run before and without the checks of the
// guard. scripts/build-app.sh does not define the flag.
func runSelfTestListener(_ path: String) throws {
    var address = sockaddr_un()
    let bytes = Array(path.utf8)
    let capacity = MemoryLayout.size(ofValue: address.sun_path)
    guard !bytes.isEmpty, bytes.count < capacity else {
        throw Refused(reason: "invalid socket path")
    }
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &address.sun_path) { raw in
        raw.copyBytes(from: bytes)
        raw[bytes.count] = 0
    }
    _ = unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Refused(reason: "cannot make the test socket") }
    defer { close(fd) }
    let bound = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard bound == 0, listen(fd, 1) == 0 else {
        throw Refused(reason: "cannot listen on the test socket")
    }
    let peer = accept(fd, nil, nil)
    guard peer >= 0 else { throw Refused(reason: "cannot accept the test socket") }
    defer { close(peer) }
    let input = FileHandle.standardInput.readDataToEndOfFile()
    if input == Data("exec\n".utf8) {
        // Another image with the connection still open: the process gets a new
        // audit token, and LOCAL_PEERTOKEN of the connection reports it too.
        var argv: [UnsafeMutablePointer<CChar>?] = [strdup("/bin/sleep"), strdup("30"), nil]
        _ = execv("/bin/sleep", &argv)
        throw Refused(reason: "cannot run the next image")
    }
}

func runSelfTest(_ arguments: [String]) -> Int32? {
    guard arguments.count == 3, arguments[1].hasPrefix("selftest-") else {
        return nil
    }
    do {
        switch arguments[1] {
        case "selftest-instance":
            let input = FileHandle.standardInput.readData(ofLength: maxArgumentBytes + 1)
            guard input.count <= maxArgumentBytes,
                  let vector = try JSONSerialization.jsonObject(with: input) as? [String]
            else { throw Refused(reason: "invalid test vector") }
            guard let helium = knownBrowsers.first(where: { $0.identifier == "net.imput.helium" }) else {
                throw Refused(reason: "no Helium entry")
            }
            let identity = try instanceIdentity(vector, known: helium, cwd: arguments[2] == "-" ? nil : arguments[2])
            FileHandle.standardOutput.write(identity)
            FileHandle.standardOutput.write(Data("\n".utf8))
        case "selftest-identity":
            let input = FileHandle.standardInput.readData(ofLength: maxArgumentBytes + 1)
            guard input.count <= maxArgumentBytes,
                  let vector = try JSONSerialization.jsonObject(with: input) as? [String]
            else { throw Refused(reason: "invalid test vector") }
            let switches = try effectiveIdentitySwitches(vector)
            FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: switches, options: [.sortedKeys]))
            FileHandle.standardOutput.write(Data("\n".utf8))
        case "selftest-parse":
            // A synthetic KERN_PROCARGS2 buffer from standard input.
            let input = FileHandle.standardInput.readData(ofLength: maxArgumentBuffer + 1)
            guard input.count <= maxArgumentBuffer else {
                throw Refused(reason: "too long")
            }
            if let name = unsafeSwitch(in: try parseProcessArguments([UInt8](input))) {
                throw Refused(reason: "--\(name)")
            }
        case "selftest-process":
            // The arguments of a real process, read like those of the browser.
            guard let target = pid_t(arguments[2]), target > 0,
                  let token = auditToken(of: target), pid(of: token) == target
            else {
                throw Refused(reason: "no process")
            }
            try checkArguments(of: target, token: token)
        case "selftest-known":
            // The allow-list and the requirement made from each entry.
            for known in knownBrowsers {
                FileHandle.standardOutput.write(Data("known \(known.identifier) \(known.team) \(known.name)\n".utf8))
                FileHandle.standardOutput.write(Data("requirement \(developerIDRequirement(known))\n".utf8))
            }
        case "selftest-app":
            // The signature on disk of an app (no launch) against the allow-list.
            var staticCode: SecStaticCode?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: arguments[2]) as CFURL, [], &staticCode) == errSecSuccess,
                  let staticCode
            else {
                throw Refused(reason: "no code")
            }
            var matched = false
            for known in knownBrowsers {
                var requirement: SecRequirement?
                guard SecRequirementCreateWithString(developerIDRequirement(known) as CFString, [], &requirement) == errSecSuccess,
                      let requirement
                else {
                    throw Refused(reason: "no requirement")
                }
                let strict = SecCSFlags(rawValue: kSecCSStrictValidate)
                if SecStaticCodeCheckValidityWithErrors(staticCode, strict, requirement, nil) == errSecSuccess {
                    matched = true
                }
            }
            guard matched else {
                throw Refused(reason: "the code is not a known signed browser")
            }
        case "selftest-server":
            // The server check of the peer of standard input, against the team and
            // the app of the argument "TEAM:APP" instead of those of the guard's own
            // signature. Its parent is not checked.
            guard let colon = arguments[2].firstIndex(of: ":") else {
                throw Refused(reason: "no team and app")
            }
            let team = String(arguments[2][..<colon])
            let app = String(arguments[2][arguments[2].index(after: colon)...])
            guard !team.isEmpty, let app = realPath(app) else {
                throw Refused(reason: "no team and app")
            }
            try checkAppFolder(app)
            _ = try checkServer(STDIN_FILENO, app: app, team: team, host: getppid())
        case "selftest-listen":
            // A signed test process that owns a real Unix listener. The Rust test
            // copies this binary to each synthetic app path before signing it.
            try runSelfTestListener(arguments[2])
        case "selftest-browser":
            // The browser check of a real process: signature and arguments.
            guard let target = pid_t(arguments[2]), target > 1 else {
                throw Refused(reason: "no process")
            }
            let checked = try checkBrowser(target)
            if checked.identity != nil { throw Refused(reason: "unsafe browser") }
        default:
            throw Refused(reason: "unknown self-test")
        }
    } catch let refused as Refused {
        FileHandle.standardOutput.write(Data("refused: \(refused.reason)\n".utf8))
        if let remedy = refused.remedy {
            FileHandle.standardOutput.write(Data(remedy.line.utf8))
        }
        return 1
    } catch {
        FileHandle.standardOutput.write(Data("refused\n".utf8))
        return 1
    }
    FileHandle.standardOutput.write(Data("allowed\n".utf8))
    return 0
}
#endif

func runGuard() -> Int32 {
    let arguments = CommandLine.arguments
    #if APASSY_BROWSER_GUARD_SELFTEST
    if let status = runSelfTest(arguments) {
        return status
    }
    #endif
    guard arguments.count == 2 else {
        FileHandle.standardError.write(Data("apassy-browser-guard: usage: apassy-browser-guard browser-parent|socket-peer|socket-server\n".utf8))
        return 1
    }
    do {
        let own = try ownApp()
        switch arguments[1] {
        case "browser-parent":
            try checkBrowserParent(app: own.app, team: own.team)
        case "socket-peer":
            try checkSocketPeer(app: own.app, team: own.team)
        case "socket-server":
            try checkSocketServer(app: own.app, team: own.team)
        default:
            throw Refused(reason: "unknown check")
        }
    } catch let refused as Refused {
        if refused.unsafeSwitch, let identity = refused.identity {
            FileHandle.standardOutput.write(Data("unsafe-switch ".utf8) + identity + Data("\n".utf8))
            return 2
        }
        if let remedy = refused.remedy {
            FileHandle.standardOutput.write(Data(remedy.line.utf8))
            return 3
        }
        FileHandle.standardError.write(Data("apassy-browser-guard: refused: \(refused.reason)\n".utf8))
        return 1
    } catch {
        FileHandle.standardError.write(Data("apassy-browser-guard: refused\n".utf8))
        return 1
    }
    FileHandle.standardOutput.write(Data("ok\n".utf8))
    return 0
}

exit(runGuard())
