// Apassy native helper: Touch ID, the data protection keychain, and the iCloud
// status of a synced file for the Rust app. The Rust crate forbids unsafe
// code, so these Apple APIs live here.
// Notifications run in a separate program, native/ApassyNotify, because
// macOS accepts a notification client only as the main program of its own
// bundle.
//
// Protocol: JSON lines on stdin and stdout. Each request line gets exactly
// one response line. The helper exits at end of input. See
// docs/operations/native-app.md.
//
// Before each request, the helper checks that its parent process is the
// signed Apassy app that contains it (Caller.swift). Any other parent gets
// `caller_not_allowed`, also for `ping` and for a malformed request.

import Foundation

func handle(_ request: Request) throws -> Fields {
    switch request.cmd {
    case "ping":
        return [
            "ok": true,
            "protocol": protocolVersion,
            "helper_version": helperVersion,
            "bundle_id": Bundle.main.bundleIdentifier ?? NSNull(),
            "keychain_access_group": keychainAccessGroup() ?? NSNull(),
            "biometry": biometryStatus(),
        ]
    case "auto_lock_read":
        return try handleAutoLockPolicyRead()
    case "auto_lock_write":
        return try handleAutoLockPolicyWrite(request)
    case "owner_policy_read":
        return try handleOwnerPolicyRead()
    case "browser_trust_read":
        return try handleBrowserTrustRead()
    case "browser_trust_write":
        return try handleBrowserTrustWrite(request)
    case "owner_policy_write":
        return try handleOwnerPolicyWrite(request)
    case "owner_session_active":
        return ["active": ownerSessionActive()]
    case "owner_lifecycle":
        try runOwnerLifecycle()
    case "authenticate":
        return try handleAuthenticate(request)
    case "keychain_store":
        return try handleKeychainStore(request)
    case "keychain_read":
        return try handleKeychainRead(request)
    case "keychain_delete":
        return try handleKeychainDelete(request)
    case "keychain_exists":
        return try handleKeychainExists(request)
    case "standalone_key_store":
        return try handleStandaloneKeyStore(request)
    case "standalone_key_read":
        return try handleStandaloneKeyRead(request)
    case "standalone_key_delete":
        return try handleStandaloneKeyDelete(request)
    case "clipboard_write":
        return try handleClipboardWrite(request)
    case "clipboard_clear":
        return try handleClipboardClear(request)
    case "ubiquity_status":
        return try handleUbiquityStatus(request)
    case "notify", "notify_status", "notify_authorize":
        throw HelperError(.notificationsUnavailable, "Notifications run in Contents/Helpers/ApassyNotify.app, not in this helper.")
    default:
        throw HelperError(.invalidRequest, "Unknown command.")
    }
}

if CommandLine.arguments.count > 1 {
    FileHandle.standardError.write(Data("apassy-helper takes no arguments. It reads JSON lines on stdin.\n".utf8))
    exit(2)
}

// Stdin has its own thread; requests remain sequential and handlers execute
// directly on main (not inside a main-queue block, so NSApplication.run can
// service dispatch callbacks during an authentication panel).
let input = ResultBox<String>()
let inputReady = DispatchSemaphore(value: 0)
let responseReady = DispatchSemaphore(value: 0)
let inputEnded = ResultBox<Bool>()
DispatchQueue.global(qos: .userInitiated).async {
    while let line = readLine(strippingNewline: true) {
        input.set(line)
        inputReady.signal()
        responseReady.wait()
    }
    inputEnded.set(true)
    inputReady.signal()
}
while true {
    inputReady.wait()
    if inputEnded.get() == true { exit(0) }
    guard let line = input.get() else { exit(1) }
    if !line.trimmingCharacters(in: .whitespaces).isEmpty {
        let response: Fields
        do {
            #if APASSY_HELPER_DEBUG_CLIPBOARD
            try requireDebugClipboardParent()
            let request = try Request.parse(line)
            guard request.cmd == "clipboard_write" || request.cmd == "clipboard_clear" else {
                throw callerNotAllowed("The Debug helper can only use the clipboard.")
            }
            response = try handle(request)
            #else
            try requireApassyParent()
            response = try handle(try Request.parse(line))
            #endif
        } catch let error as HelperError {
            response = errorResponse(error)
        } catch {
            response = errorResponse(HelperError(.internalError, "Unexpected helper error."))
        }
        writeResponse(response)
    }
    responseReady.signal()
}
