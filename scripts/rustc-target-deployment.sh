#!/bin/bash
# RUSTC_WRAPPER of scripts/build-mac-native.sh: MACOSX_DEPLOYMENT_TARGET reaches only the
# rustc of the --target crates (the static library). Cargo compiles the host crates
# (proc-macros, build scripts) without --target; a proc-macro dylib linked for macOS 15.0 by
# the linker of Xcode 27 does not load in rustc (E0463, "mis-aligned LINKEDIT string pool").
# Build scripts still run with the variable, so the C code that cc builds keeps it.
case " $* " in
    *" --target "* | *" --target="*) ;;
    *) unset MACOSX_DEPLOYMENT_TARGET ;;
esac
exec "$@"
