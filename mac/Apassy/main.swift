import ApassyMacCoreFFI
import Darwin

apassy_mac_harden()

let code = CommandLine.unsafeArgv.withMemoryRebound(
    to: UnsafePointer<CChar>?.self,
    capacity: Int(CommandLine.argc)
) { argv in
    apassy_mac_command(CommandLine.argc, argv)
}
if code != -1 {
    exit(code)
}

ApassyApp.main()
