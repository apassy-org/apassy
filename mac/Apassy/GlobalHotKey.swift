import Carbon

@MainActor
final class GlobalHotKey {
    private static let identity = EventHotKeyID(signature: 0x41505359, id: 1) // APSY
    private let action: @MainActor () -> Void
    private var handler: EventHandlerRef?
    private var key: EventHotKeyRef?

    init?(action: @escaping @MainActor () -> Void) {
        self.action = action
        var event = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let status = InstallEventHandler(GetApplicationEventTarget(), { _, event, userData in
            guard let event, let userData else { return OSStatus(eventNotHandledErr) }
            var identity = EventHotKeyID()
            let status = GetEventParameter(
                event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
                nil, MemoryLayout<EventHotKeyID>.size, nil, &identity
            )
            guard status == noErr else { return status }
            return MainActor.assumeIsolated {
                guard identity.signature == Self.identity.signature, identity.id == Self.identity.id else {
                    return OSStatus(eventNotHandledErr)
                }
                Unmanaged<GlobalHotKey>.fromOpaque(userData).takeUnretainedValue().action()
                return noErr
            }
        }, 1, &event, Unmanaged.passUnretained(self).toOpaque(), &handler)
        guard status == noErr else { return nil }

        guard RegisterEventHotKey(
            UInt32(kVK_ANSI_A), UInt32(cmdKey | shiftKey), Self.identity, GetApplicationEventTarget(), 0, &key
        ) == noErr else {
            stop()
            return nil
        }
    }

    func stop() {
        if let key { UnregisterEventHotKey(key) }
        if let handler { RemoveEventHandler(handler) }
        key = nil
        handler = nil
    }
}
