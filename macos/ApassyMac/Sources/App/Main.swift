import AppKit
#if APASSY_FFI
import ApassyDesktopFFI
#endif

/// The entry point. The shipped app's executable (`Apassy.app/Contents/MacOS/apassy`) is
/// also the `apassy` command line (ADR 0050 stage 5): with arguments it runs the command
/// in the Rust backend (`apassy_desktop_cli_main`) and exits, without a window.
@main
enum Main {
    @MainActor
    static func main() {
        #if APASSY_FFI
        if let first = CommandLine.arguments.dropFirst().first, !isLaunchArgument(first) {
            exit(apassy_desktop_cli_main(CommandLine.argc, CommandLine.unsafeArgv))
        }
        #endif
        ApassyMacApp.main()
    }

    /// The arguments of a window launch: LaunchServices (`-psn_…`), AppKit and Xcode
    /// (`-NS…`, `-Apple…`, each with a value), and this app's demo and snapshot modes
    /// (`-Apassy…`). No command of the command line starts so.
    static func isLaunchArgument(_ argument: String) -> Bool {
        ["-psn_", "-NS", "-Apple", "-Apassy"].contains { argument.hasPrefix($0) }
    }
}
