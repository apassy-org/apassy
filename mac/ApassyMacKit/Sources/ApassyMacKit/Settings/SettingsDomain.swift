public enum SettingsDomain {
    public static let isAvailable = true
    /// Cancel of the model install is a short control: it only sets a flag in Rust.
    public static let readOperations: Set<String> = ["settings", "bouncer_cancel_install"]
}
