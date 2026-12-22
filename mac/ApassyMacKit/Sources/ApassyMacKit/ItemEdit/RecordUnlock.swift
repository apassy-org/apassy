extension SessionModel {
    /// The unlock of the vault on the screen. A form, a sheet, or an action of a row keeps it as
    /// `VaultFence.unlockID` for its write, because the active vault can change before the write starts.
    ///
    /// Nil while the vault list is not read, or is not the list of the vault that this model shows.
    public var shownUnlockID: String? {
        guard let path = session?.vault?.path, let vault = multiVault.activeVault, vault.path == path else {
            return nil
        }
        return vault.unlockID
    }
}

extension MacCore {
    /// The unlock to keep for a record that is read next: the one of its caller, or else the last one
    /// that the app read. Take it before the record. A record of a later vault is then refused.
    func unlockToKeep(_ unlockID: String?) -> String? { unlockID ?? activeUnlockID }
}
