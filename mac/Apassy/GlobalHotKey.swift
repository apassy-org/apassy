import Carbon

private let hotKeySignature: OSType = 0x41505359 // APSY

// Main-actor isolation makes the box Sendable, so the Carbon handler can pass
// it into `MainActor.assumeIsolated` without sending the raw pointer.
@MainActor
private final class HotKeyCallback {
    nonisolated let id: UInt32
    let action: @MainActor () -> Void

    init(id: UInt32, action: @escaping @MainActor () -> Void) {
        self.id = id
        self.action = action
    }
}

private func hotKeyHandler(
    _ handler: EventHandlerCallRef?, _ event: EventRef?, _ userData: UnsafeMutableRawPointer?
) -> OSStatus {
    guard let event, let userData else { return OSStatus(eventNotHandledErr) }
    var identity = EventHotKeyID()
    let status = GetEventParameter(
        event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
        nil, MemoryLayout<EventHotKeyID>.size, nil, &identity
    )
    guard status == noErr else { return status }
    let callback = Unmanaged<HotKeyCallback>.fromOpaque(userData).takeUnretainedValue()
    guard identity.signature == hotKeySignature, identity.id == callback.id else {
        return OSStatus(eventNotHandledErr)
    }
    MainActor.assumeIsolated { callback.action() }
    return noErr
}

@MainActor
final class GlobalHotKey {
    private let callback: HotKeyCallback
    private var handler: EventHandlerRef?
    private var key: EventHotKeyRef?

    init?(keyCode: UInt32, modifiers: UInt32, id: UInt32, action: @escaping @MainActor () -> Void) {
        callback = HotKeyCallback(id: id, action: action)
        let hotKeyID = EventHotKeyID(signature: hotKeySignature, id: id)
        var event = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        // The stored callback outlives the Carbon handler. Main-actor teardown
        // removes the handler before Swift releases the callback.
        let status = InstallEventHandler(
            GetApplicationEventTarget(), hotKeyHandler, 1, &event,
            Unmanaged.passUnretained(callback).toOpaque(), &handler
        )
        guard status == noErr else { return nil }

        guard RegisterEventHotKey(
            keyCode, modifiers, hotKeyID, GetApplicationEventTarget(), 0, &key
        ) == noErr else {
            stop()
            return nil
        }
    }

    isolated deinit { stop() }

    func stop() {
        if let key { UnregisterEventHotKey(key) }
        if let handler { RemoveEventHandler(handler) }
        key = nil
        handler = nil
    }
}
