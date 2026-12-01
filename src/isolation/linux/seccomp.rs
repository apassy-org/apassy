//! The system call filter of a sandbox: no `AF_VSOCK` socket and no io_uring.
//!
//! A network namespace holds the IP, Unix-abstract, and netlink sockets of a
//! sandbox, but not `AF_VSOCK`: the family of the virtual machine sockets belongs to
//! no namespace. In a virtual machine (a CI runner, a cloud host, WSL, a Hyper-V or
//! KVM guest) a process in a new network namespace can still open a vsock socket and
//! connect to the hypervisor or to a host service (CID 2), past the bridge. So
//! [`install`] puts a seccomp filter on the init process of the sandbox
//! ([`super::bridge_main`]), before it starts a listener thread or the program.
//!
//! The filter:
//!
//! - lets every other system call through (default `ALLOW`): it closes one way out,
//!   and is not a full system call allow list;
//! - answers `EPERM` to `socket` and `socketpair` when the low 32 bits of the first
//!   argument (the family, a C `int`, of which the kernel reads only those bits) are
//!   `AF_VSOCK`, so a family with high bits set is refused too;
//! - answers `EPERM` to `io_uring_setup`, `io_uring_enter`, and `io_uring_register`:
//!   `IORING_OP_SOCKET` makes a socket without the `socket` system call;
//! - on x86_64 also covers the x32 numbers of those calls (the native number with
//!   bit 30 set): x32 system calls report the x86_64 architecture to seccomp;
//! - kills the process for any other architecture (the arch check of seccompiler):
//!   on x86_64 the i386 `int 0x80` entry, on aarch64 the AArch32 entry, whose
//!   numbers are different.
//!
//! The kernel keeps a seccomp filter for the life of the process and copies it to
//! each child, across `fork` and `execve`; no system call removes it. A filter that a
//! program of the sandbox adds later runs too, and the strictest answer wins, so an
//! `ALLOW` filter on top cannot undo this `EPERM`. Installing sets
//! `PR_SET_NO_NEW_PRIVS`, which bubblewrap sets too. It uses `TSYNC`, so a thread of
//! the init process cannot keep running without the filter, and a failure stops the
//! sandbox ([`super::EXIT_SETUP`]): there is no run without it.
//!
//! No descriptor is involved: the filter is made in this process from constants,
//! not passed in through a file or an inherited descriptor (bubblewrap's
//! `--seccomp FD`).

// `libc::c_long` is `i64` here but `i32` on 32-bit targets, so `i64::from` stays.
#![allow(clippy::useless_conversion)]

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

/// The answer of a refused call.
pub(super) const DENIED_ERRNO: u32 = libc::EPERM as u32;

/// The family that a network namespace does not hold.
pub(super) const AF_VSOCK: u32 = libc::AF_VSOCK as u32;

/// x86_64: an x32 system call is the native number with this bit set (the kernel's
/// `__X32_SYSCALL_BIT`).
#[cfg(target_arch = "x86_64")]
pub(super) const X32_SYSCALL_BIT: i64 = 0x4000_0000;

/// The architecture of this build, as seccompiler names it. `None`: no filter can be
/// made, so no sandbox starts.
#[cfg(target_arch = "x86_64")]
const ARCH: Option<TargetArch> = Some(TargetArch::x86_64);
#[cfg(target_arch = "aarch64")]
const ARCH: Option<TargetArch> = Some(TargetArch::aarch64);
#[cfg(target_arch = "riscv64")]
const ARCH: Option<TargetArch> = Some(TargetArch::riscv64);
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
const ARCH: Option<TargetArch> = None;

/// The calls that make a socket of a family given in their first argument.
pub(super) fn family_calls() -> Vec<i64> {
    with_x32(&[i64::from(libc::SYS_socket), i64::from(libc::SYS_socketpair)])
}

/// The io_uring calls, refused whatever their arguments.
pub(super) fn io_uring_calls() -> Vec<i64> {
    with_x32(&[
        i64::from(libc::SYS_io_uring_setup),
        i64::from(libc::SYS_io_uring_enter),
        i64::from(libc::SYS_io_uring_register),
    ])
}

/// Each number, and on x86_64 both its native and its x32 form.
fn with_x32(numbers: &[i64]) -> Vec<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        numbers
            .iter()
            .flat_map(|nr| [nr & !X32_SYSCALL_BIT, nr | X32_SYSCALL_BIT])
            .collect()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        numbers.to_vec()
    }
}

/// The filter of this architecture as classic BPF.
pub(super) fn program() -> Result<BpfProgram, String> {
    let arch = ARCH.ok_or_else(|| {
        format!(
            "no system call filter for the {} architecture, so the sandbox does not start",
            std::env::consts::ARCH
        )
    })?;
    let fail =
        |err: seccompiler::BackendError| format!("cannot make the system call filter: {err}");
    // Dword: the low 32 bits of the argument, the C `int` that the kernel reads.
    let vsock = SeccompCondition::new(
        0,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        u64::from(AF_VSOCK),
    )
    .map_err(fail)?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for nr in family_calls() {
        rules.insert(
            nr,
            vec![SeccompRule::new(vec![vsock.clone()]).map_err(fail)?],
        );
    }
    for nr in io_uring_calls() {
        // No rule: the number alone matches.
        rules.insert(nr, Vec::new());
    }
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(DENIED_ERRNO),
        arch,
    )
    .map_err(fail)?;
    BpfProgram::try_from(filter).map_err(fail)
}

/// Put the filter on every thread of this process, for good. Call it before any
/// thread or child that must not escape it starts.
pub(super) fn install() -> Result<(), String> {
    let program = program()?;
    seccompiler::apply_filter_all_threads(&program).map_err(|err| {
        format!(
            "cannot install the system call filter ({err}); this kernel needs seccomp filters (CONFIG_SECCOMP_FILTER)"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use seccompiler::sock_filter;

    // `struct seccomp_data`: nr (4 bytes), arch (4), instruction_pointer (8), args.
    const NR_OFFSET: u32 = 0;
    const ARCH_OFFSET: u32 = 4;
    const ARGS_OFFSET: u32 = 16;

    const RET_KILL_PROCESS: u32 = 0x8000_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const EPERM_ANSWER: u32 = RET_ERRNO | DENIED_ERRNO;

    // AUDIT_ARCH_* of linux/audit.h.
    const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    const AUDIT_ARCH_I386: u32 = 3 | 0x4000_0000;
    const AUDIT_ARCH_AARCH64: u32 = 183 | 0x8000_0000 | 0x4000_0000;
    const AUDIT_ARCH_ARM: u32 = 40 | 0x4000_0000;
    const AUDIT_ARCH_RISCV64: u32 = 243 | 0x8000_0000 | 0x4000_0000;

    #[cfg(target_arch = "x86_64")]
    const NATIVE: u32 = AUDIT_ARCH_X86_64;
    #[cfg(target_arch = "aarch64")]
    const NATIVE: u32 = AUDIT_ARCH_AARCH64;
    #[cfg(target_arch = "riscv64")]
    const NATIVE: u32 = AUDIT_ARCH_RISCV64;

    /// One system call as seccomp sees it.
    struct Call {
        nr: i64,
        arch: u32,
        args: [u64; 6],
    }

    fn call(nr: i64, args: &[u64]) -> Call {
        let mut all = [0u64; 6];
        all[..args.len()].copy_from_slice(args);
        Call {
            nr,
            arch: NATIVE,
            args: all,
        }
    }

    impl Call {
        /// The 32-bit word at `offset` of `struct seccomp_data` (little endian).
        fn word(&self, offset: u32) -> u32 {
            match offset {
                NR_OFFSET => self.nr as u32,
                ARCH_OFFSET => self.arch,
                // The instruction pointer: never read by this filter.
                8 | 12 => panic!("the filter reads the instruction pointer"),
                _ => {
                    assert!((ARGS_OFFSET..ARGS_OFFSET + 48).contains(&offset));
                    assert_eq!(offset % 4, 0, "an unaligned load");
                    let index = ((offset - ARGS_OFFSET) / 8) as usize;
                    let arg = self.args[index];
                    if (offset - ARGS_OFFSET).is_multiple_of(8) {
                        arg as u32
                    } else {
                        (arg >> 32) as u32
                    }
                }
            }
        }
    }

    /// A strict classic BPF machine with the instructions that a seccomp filter of
    /// seccompiler uses: any other instruction, a jump out of the program, or a
    /// program that ends without `RET` fails the test.
    fn evaluate(program: &[sock_filter], call: &Call) -> u32 {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        let mut steps = 0;
        loop {
            steps += 1;
            assert!(steps <= program.len(), "a jump went back");
            let ins = program.get(pc).expect("the program ran past its end");
            let next = pc + 1;
            match ins.code {
                // BPF_LD | BPF_W | BPF_ABS
                0x20 => {
                    acc = call.word(ins.k);
                    pc = next;
                }
                // BPF_ALU | BPF_AND | BPF_K
                0x54 => {
                    acc &= ins.k;
                    pc = next;
                }
                // BPF_JMP | BPF_JA
                0x05 => pc = next + ins.k as usize,
                // BPF_JMP | BPF_JEQ | BPF_K, JGT, JGE
                0x15 | 0x25 | 0x35 => {
                    let taken = match ins.code {
                        0x15 => acc == ins.k,
                        0x25 => acc > ins.k,
                        _ => acc >= ins.k,
                    };
                    pc = next + usize::from(if taken { ins.jt } else { ins.jf });
                }
                // BPF_RET | BPF_K
                0x06 => return ins.k,
                other => panic!("unexpected instruction {other:#x}"),
            }
        }
    }

    fn filter() -> BpfProgram {
        program().expect("the filter of this architecture")
    }

    const AF_UNIX: u64 = libc::AF_UNIX as u64;
    const AF_INET: u64 = libc::AF_INET as u64;
    const AF_INET6: u64 = libc::AF_INET6 as u64;
    const AF_NETLINK: u64 = libc::AF_NETLINK as u64;
    const SOCK_STREAM: u64 = libc::SOCK_STREAM as u64;

    #[test]
    fn the_constants_are_the_kernel_ones() {
        assert_eq!(AF_VSOCK, 40);
        assert_eq!(DENIED_ERRNO, 1);
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(family_calls(), vec![41, 0x4000_0029, 53, 0x4000_0035]);
            assert_eq!(
                io_uring_calls(),
                vec![425, 0x4000_01a9, 426, 0x4000_01aa, 427, 0x4000_01ab]
            );
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(family_calls(), vec![198, 199]);
            assert_eq!(io_uring_calls(), vec![425, 426, 427]);
        }
    }

    #[test]
    fn a_vsock_socket_and_socketpair_are_refused_with_eperm() {
        let program = filter();
        for nr in family_calls() {
            assert_eq!(
                evaluate(&program, &call(nr, &[u64::from(AF_VSOCK), SOCK_STREAM, 0])),
                EPERM_ANSWER,
                "{nr:#x}"
            );
            // SOCK_NONBLOCK | SOCK_CLOEXEC in the type change nothing.
            assert_eq!(
                evaluate(
                    &program,
                    &call(
                        nr,
                        &[u64::from(AF_VSOCK), SOCK_STREAM | 0o4000 | 0o2000000, 0]
                    )
                ),
                EPERM_ANSWER
            );
        }
    }

    /// The kernel reads the family as an `int`: high bits of the register do not
    /// change it, so they must not get past the filter either.
    #[test]
    fn a_vsock_family_with_high_bits_is_refused_too() {
        let program = filter();
        for nr in family_calls() {
            for high in [1u64 << 32, 0xffff_ffff_0000_0000, 0x8000_0000_0000_0000] {
                assert_eq!(
                    evaluate(
                        &program,
                        &call(nr, &[high | u64::from(AF_VSOCK), SOCK_STREAM])
                    ),
                    EPERM_ANSWER,
                    "{nr:#x} {high:#x}"
                );
            }
            // The same high bits on another family stay allowed.
            assert_eq!(
                evaluate(&program, &call(nr, &[(1 << 32) | AF_UNIX, SOCK_STREAM])),
                RET_ALLOW
            );
        }
    }

    #[test]
    fn other_families_and_other_calls_are_allowed() {
        let program = filter();
        for nr in family_calls() {
            for family in [AF_UNIX, AF_INET, AF_INET6, AF_NETLINK, 0, 39, 41, 0xff] {
                assert_eq!(
                    evaluate(&program, &call(nr, &[family, SOCK_STREAM, 0])),
                    RET_ALLOW,
                    "{nr:#x} family {family}"
                );
            }
            // AF_VSOCK in another argument is not the family.
            assert_eq!(
                evaluate(&program, &call(nr, &[AF_UNIX, u64::from(AF_VSOCK), 40])),
                RET_ALLOW
            );
        }
        for nr in [
            i64::from(libc::SYS_connect),
            i64::from(libc::SYS_bind),
            i64::from(libc::SYS_accept4),
            i64::from(libc::SYS_sendmsg),
            i64::from(libc::SYS_read),
            i64::from(libc::SYS_write),
            i64::from(libc::SYS_execve),
            i64::from(libc::SYS_clone),
            i64::from(libc::SYS_seccomp),
            i64::from(libc::SYS_prctl),
        ] {
            assert_eq!(
                evaluate(&program, &call(nr, &[u64::from(AF_VSOCK), 1, 2])),
                RET_ALLOW,
                "{nr}"
            );
        }
    }

    #[test]
    fn io_uring_is_refused_whatever_its_arguments() {
        let program = filter();
        assert_eq!(io_uring_calls().len() % 3, 0);
        for nr in io_uring_calls() {
            for args in [&[][..], &[1, 0][..], &[u64::MAX, u64::MAX, 7, 8, 9, 10][..]] {
                assert_eq!(evaluate(&program, &call(nr, args)), EPERM_ANSWER, "{nr:#x}");
            }
        }
    }

    /// x32 system calls report `AUDIT_ARCH_X86_64` and carry bit 30 in the number:
    /// without their own rules they would get past the native ones.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_numbers_are_covered() {
        let program = filter();
        let socket = i64::from(libc::SYS_socket) | X32_SYSCALL_BIT;
        let socketpair = i64::from(libc::SYS_socketpair) | X32_SYSCALL_BIT;
        for nr in [socket, socketpair] {
            assert_eq!(
                evaluate(&program, &call(nr, &[u64::from(AF_VSOCK), SOCK_STREAM])),
                EPERM_ANSWER
            );
            assert_eq!(
                evaluate(&program, &call(nr, &[(7 << 32) | u64::from(AF_VSOCK)])),
                EPERM_ANSWER
            );
            assert_eq!(
                evaluate(&program, &call(nr, &[AF_INET, SOCK_STREAM])),
                RET_ALLOW
            );
        }
        for nr in [425, 426, 427] {
            assert_eq!(
                evaluate(&program, &call(nr | X32_SYSCALL_BIT, &[])),
                EPERM_ANSWER
            );
        }
    }

    /// A call of another ABI has other numbers: the filter kills the process before
    /// it reads a number.
    #[test]
    fn another_architecture_kills_the_process() {
        let program = filter();
        for arch in [
            AUDIT_ARCH_X86_64,
            AUDIT_ARCH_I386,
            AUDIT_ARCH_AARCH64,
            AUDIT_ARCH_ARM,
            AUDIT_ARCH_RISCV64,
            0,
        ] {
            if arch == NATIVE {
                continue;
            }
            // `socket` of i386 is 359; AF_UNIX would be allowed natively.
            for nr in [0, 41, 102, 359, 425] {
                let foreign = Call {
                    nr,
                    arch,
                    args: [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
                };
                assert_eq!(
                    evaluate(&program, &foreign),
                    RET_KILL_PROCESS,
                    "{arch:#x} {nr}"
                );
            }
        }
        // The first instructions are the arch check, before the number is loaded.
        assert_eq!((program[0].code, program[0].k), (0x20, ARCH_OFFSET));
        assert_eq!((program[1].code, program[1].k), (0x15, NATIVE));
        assert_eq!((program[2].code, program[2].k), (0x06, RET_KILL_PROCESS));
    }

    /// The program is small, fits the kernel's limit, and holds no other action.
    #[test]
    fn the_program_is_short_and_has_only_the_three_answers() {
        let program = filter();
        assert!(!program.is_empty());
        assert!(program.len() < 128, "{} instructions", program.len());
        for ins in program.iter().filter(|ins| ins.code == 0x06) {
            assert!(
                [RET_ALLOW, EPERM_ANSWER, RET_KILL_PROCESS].contains(&ins.k),
                "{:#x}",
                ins.k
            );
        }
        // Each load reads the arch, the number, or the low word of the family.
        for ins in program.iter().filter(|ins| ins.code == 0x20) {
            assert!(
                [ARCH_OFFSET, NR_OFFSET, ARGS_OFFSET].contains(&ins.k),
                "a load at {}",
                ins.k
            );
        }
        // Deterministic: the same build makes the same program.
        assert_eq!(program, filter());
    }
}
