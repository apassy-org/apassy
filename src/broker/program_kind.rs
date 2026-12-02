//! What a program file is, read from the same bytes that the broker hashes before a
//! capture runs it (`agent_items`, owner decision D2 and its review of 2026-12-02).
//!
//! - **Native**: a Mach-O file (also universal) or an ELF file that loads libraries only
//!   from the system folders, by absolute paths. It runs from a private copy, and the
//!   owner can allow it for later runs ("Allow This Program").
//! - **Native, linked**: a native file that names a library, a search path, or a loader
//!   outside the system folders by an absolute path, such as the `lib` folder of
//!   Homebrew. It runs from a private copy. Apassy never keeps it: a process of the user
//!   can change that library.
//! - **Native, relative**: a native file that names a library or a search path relative
//!   to itself or to the working folder (`@executable_path`, `@loader_path`, `@rpath`,
//!   a path without `/` at the start, `$ORIGIN`), or that sets a loader variable
//!   (`LC_DYLD_ENVIRONMENT`). A copy would not find those files, so it runs in place.
//!   Apassy never keeps it.
//! - **Other**: a script or any other file, and any file that the classifier cannot
//!   read in full. It runs in place. Apassy never keeps it: the interpreter and the files
//!   that a script reads are not part of the hash.
//!
//! Limits: for an ELF file the classifier reads the loader (`PT_INTERP`) and looks for
//! `$ORIGIN` anywhere in the file; it does not read the other library search paths
//! (`RUNPATH`, `RPATH`). For any native file it reads what the file names, not what the
//! program does when it runs (`dlopen`, its own configuration).

/// What a program file is ([module documentation](self)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ProgramKind {
    Native,
    NativeLinked,
    NativeRelative,
    Other,
}

impl ProgramKind {
    /// The program runs from a private copy of its content: a native file that names no
    /// file relative to itself.
    pub(super) fn runs_from_copy(self) -> bool {
        matches!(self, Self::Native | Self::NativeLinked)
    }

    /// The owner can allow the program for later runs: a native file whose libraries are
    /// all of the system.
    pub(super) fn can_be_kept(self) -> bool {
        self == Self::Native
    }

    fn rank(self) -> u8 {
        match self {
            Self::Native => 0,
            Self::NativeLinked => 1,
            Self::NativeRelative => 2,
            Self::Other => 3,
        }
    }

    /// The stricter of two kinds.
    fn worse(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// The first bytes that the classifier keeps: the ELF headers and the fat header.
const HEAD_BYTES: usize = 64 * 1024;
/// The most bytes of load commands that one Mach-O image may have.
const MAX_COMMAND_BYTES: u64 = 1 << 20;
/// The most images of a universal Mach-O file.
const MAX_IMAGES: u32 = 16;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;

const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_DYLINKER: u32 = 0xe;
const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
const LC_REEXPORT_DYLIB: u32 = 0x1f | LC_REQ_DYLD;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | LC_REQ_DYLD;
const LC_DYLD_ENVIRONMENT: u32 = 0x27;

const PT_INTERP: u32 = 3;

/// The folders of the system libraries of macOS.
const MACH_SYSTEM: &[&[u8]] = &[b"/usr/lib/", b"/System/"];
/// The loader of macOS.
const MACH_LOADER: &[u8] = b"/usr/lib/dyld";
/// The folders of the system loaders of Linux.
const ELF_SYSTEM: &[&[u8]] = &[
    b"/lib/",
    b"/lib64/",
    b"/lib32/",
    b"/libx32/",
    b"/usr/lib/",
    b"/usr/lib64/",
    b"/usr/lib32/",
    b"/usr/libx32/",
];
const ORIGIN: &[u8] = b"$ORIGIN";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// Fewer bytes than the magic number, or a fat header that is not complete yet.
    Unknown,
    Elf,
    MachO,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Magic,
    Header,
    Commands,
}

/// One Mach-O image: its header and load commands, as they come.
#[derive(Debug)]
struct Image {
    start: u64,
    data: Vec<u8>,
    want: u64,
    stage: Stage,
    big: bool,
    header: usize,
}

impl Image {
    fn at(start: u64) -> Self {
        Self {
            start,
            data: Vec::new(),
            want: 4,
            stage: Stage::Magic,
            big: false,
            header: 0,
        }
    }

    /// The next stage when the bytes of this one are in. `None`: not a Mach-O image, or
    /// load commands that are too large.
    fn grow(&mut self) -> Option<()> {
        match self.stage {
            Stage::Magic => {
                let (big, header) = match read_u32(&self.data, 0, false)? {
                    MH_MAGIC => (false, 28),
                    MH_MAGIC_64 => (false, 32),
                    MH_CIGAM => (true, 28),
                    MH_CIGAM_64 => (true, 32),
                    _ => return None,
                };
                self.big = big;
                self.header = header;
                self.want = header as u64;
                self.stage = Stage::Header;
            }
            Stage::Header => {
                let commands = u64::from(read_u32(&self.data, 20, self.big)?);
                if commands > MAX_COMMAND_BYTES {
                    return None;
                }
                self.want = self.header as u64 + commands;
                self.stage = Stage::Commands;
            }
            Stage::Commands => {}
        }
        Some(())
    }

    fn complete(&self) -> bool {
        self.stage == Stage::Commands && self.data.len() as u64 == self.want
    }

    /// The kind of this image from its load commands. `None` when they do not fit.
    fn kind(&self) -> Option<ProgramKind> {
        let count = read_u32(&self.data, 16, self.big)?;
        let mut offset = self.header;
        let mut kind = ProgramKind::Native;
        for _ in 0..count {
            let cmd = read_u32(&self.data, offset, self.big)?;
            let size = read_u32(&self.data, offset + 4, self.big)? as usize;
            let end = offset.checked_add(size)?;
            if size < 8 || end > self.data.len() {
                return None;
            }
            let body = &self.data[offset..end];
            kind = kind.worse(match cmd {
                LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
                | LC_LOAD_UPWARD_DYLIB | LC_RPATH => {
                    path_kind(command_text(body, self.big)?, MACH_SYSTEM)
                }
                LC_LOAD_DYLINKER => {
                    let loader = command_text(body, self.big)?;
                    if loader == MACH_LOADER {
                        ProgramKind::Native
                    } else {
                        path_kind(loader, &[])
                    }
                }
                LC_DYLD_ENVIRONMENT => ProgramKind::NativeRelative,
                _ => ProgramKind::Native,
            });
            offset = end;
        }
        Some(kind)
    }
}

/// The text of a load command (`lc_str`): at the offset that the command names, up to
/// its first NUL byte.
fn command_text(body: &[u8], big: bool) -> Option<&[u8]> {
    let at = read_u32(body, 8, big)? as usize;
    if at < 12 || at >= body.len() {
        return None;
    }
    let text = &body[at..];
    Some(text.split(|byte| *byte == 0).next().unwrap_or_default())
}

/// A library path: of the system (absolute, in one of `system`, without `..`), linked
/// (any other absolute path), or relative (anything else).
fn path_kind(path: &[u8], system: &[&[u8]]) -> ProgramKind {
    if !path.starts_with(b"/") {
        return ProgramKind::NativeRelative;
    }
    let up = path.windows(3).any(|part| part == b"/..");
    if !up && system.iter().any(|folder| path.starts_with(folder)) {
        ProgramKind::Native
    } else {
        ProgramKind::NativeLinked
    }
}

fn read_u16(data: &[u8], at: usize, big: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(if big {
        u16::from_be_bytes(bytes)
    } else {
        u16::from_le_bytes(bytes)
    })
}

fn read_u32(data: &[u8], at: usize, big: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
}

fn read_u64(data: &[u8], at: usize, big: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(if big {
        u64::from_be_bytes(bytes)
    } else {
        u64::from_le_bytes(bytes)
    })
}

/// Reads the bytes of a program in order, as the broker hashes them, and tells its
/// [`ProgramKind`] at the end.
#[derive(Debug)]
pub(super) struct Classifier {
    seen: u64,
    head: Vec<u8>,
    format: Format,
    images: Vec<Image>,
    broken: bool,
    tail: Vec<u8>,
    origin: bool,
}

impl Default for Classifier {
    fn default() -> Self {
        Self {
            seen: 0,
            head: Vec::new(),
            format: Format::Unknown,
            images: Vec::new(),
            broken: false,
            tail: Vec::new(),
            origin: false,
        }
    }
}

impl Classifier {
    /// The next bytes of the file.
    pub(super) fn feed(&mut self, part: &[u8]) {
        let at = self.seen;
        self.seen = self.seen.saturating_add(part.len() as u64);
        if self.head.len() < HEAD_BYTES {
            let take = (HEAD_BYTES - self.head.len()).min(part.len());
            self.head.extend_from_slice(&part[..take]);
        }
        if self.format == Format::Unknown {
            self.detect();
        }
        match self.format {
            Format::Elf => self.scan_origin(part),
            Format::MachO => self.fill(at, part),
            Format::Unknown | Format::Other => {}
        }
    }

    /// The kind of the file, when all of it was fed.
    pub(super) fn finish(self) -> ProgramKind {
        if self.broken {
            return ProgramKind::Other;
        }
        match self.format {
            Format::Elf => self.elf_kind().unwrap_or(ProgramKind::Other),
            Format::MachO => self.mach_kind().unwrap_or(ProgramKind::Other),
            Format::Unknown | Format::Other => ProgramKind::Other,
        }
    }

    fn detect(&mut self) {
        let Some(magic) = read_u32(&self.head, 0, true) else {
            return;
        };
        if self.head.starts_with(b"\x7fELF") {
            self.format = Format::Elf;
            return;
        }
        let little = magic.swap_bytes();
        if [MH_MAGIC, MH_MAGIC_64, MH_CIGAM, MH_CIGAM_64].contains(&little) {
            self.images.push(Image::at(0));
            self.format = Format::MachO;
            return;
        }
        let entry = match magic {
            FAT_MAGIC => 20,
            FAT_MAGIC_64 => 32,
            _ => {
                self.format = Format::Other;
                return;
            }
        };
        let Some(count) = read_u32(&self.head, 4, true) else {
            return;
        };
        // A Java class file starts with the same number; its version is never this low.
        if count == 0 || count > MAX_IMAGES {
            self.format = Format::Other;
            return;
        }
        let table = 8 + count as usize * entry;
        if self.head.len() < table {
            return;
        }
        for index in 0..count as usize {
            let at = 8 + index * entry;
            let start = if entry == 20 {
                read_u32(&self.head, at + 8, true).map(u64::from)
            } else {
                read_u64(&self.head, at + 8, true)
            };
            match start {
                Some(start) if start >= table as u64 => self.images.push(Image::at(start)),
                _ => {
                    self.format = Format::Other;
                    return;
                }
            }
        }
        // The bytes before this part are fewer than the fat header, so they are in the
        // head: [`Self::feed`] fills the images next.
        self.format = Format::MachO;
    }

    /// Take the bytes that each image wants from the head and from `part`, which starts
    /// at `at`. A byte that went by and is not in the head breaks the classification.
    fn fill(&mut self, at: u64, part: &[u8]) {
        let Self {
            head,
            images,
            broken,
            ..
        } = self;
        for image in images.iter_mut() {
            loop {
                if image.data.len() as u64 >= image.want {
                    if image.stage == Stage::Commands {
                        break;
                    }
                    if image.grow().is_none() {
                        *broken = true;
                        break;
                    }
                    continue;
                }
                let (Some(position), Some(end)) = (
                    image.start.checked_add(image.data.len() as u64),
                    image.start.checked_add(image.want),
                ) else {
                    *broken = true;
                    break;
                };
                let from_head = position < head.len() as u64;
                let in_part = position >= at && position < at + part.len() as u64;
                let source = if from_head {
                    &head[position as usize..end.min(head.len() as u64) as usize]
                } else if in_part {
                    &part[(position - at) as usize..(end - at).min(part.len() as u64) as usize]
                } else {
                    if position < at {
                        *broken = true;
                    }
                    break;
                };
                image.data.extend_from_slice(source);
            }
        }
    }

    fn scan_origin(&mut self, part: &[u8]) {
        if self.origin || part.is_empty() {
            return;
        }
        // The last bytes before this part and the first bytes of it hold a text that
        // spans the two.
        let keep = ORIGIN.len() - 1;
        let mut edge = std::mem::take(&mut self.tail);
        edge.extend_from_slice(&part[..part.len().min(keep)]);
        self.origin = contains(&edge, ORIGIN) || contains(part, ORIGIN);
        self.tail = if part.len() >= keep {
            part[part.len() - keep..].to_vec()
        } else {
            edge[edge.len().saturating_sub(keep)..].to_vec()
        };
    }

    fn mach_kind(&self) -> Option<ProgramKind> {
        if self.images.is_empty() {
            return None;
        }
        let mut kind = ProgramKind::Native;
        for image in &self.images {
            if !image.complete() {
                return None;
            }
            kind = kind.worse(image.kind()?);
        }
        Some(kind)
    }

    fn elf_kind(&self) -> Option<ProgramKind> {
        if self.origin {
            return Some(ProgramKind::NativeRelative);
        }
        let head = &self.head;
        let big = match head.get(5)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let (table, entry, count, size) = match head.get(4)? {
            1 => (
                u64::from(read_u32(head, 28, big)?),
                read_u16(head, 42, big)?,
                read_u16(head, 44, big)?,
                32,
            ),
            2 => (
                read_u64(head, 32, big)?,
                read_u16(head, 54, big)?,
                read_u16(head, 56, big)?,
                56,
            ),
            _ => return None,
        };
        if usize::from(entry) < size {
            return None;
        }
        let mut kind = ProgramKind::Native;
        for index in 0..u64::from(count) {
            let at = usize::try_from(table.checked_add(index * u64::from(entry))?).ok()?;
            if read_u32(head, at, big)? != PT_INTERP {
                continue;
            }
            let (offset, length) = if size == 32 {
                (
                    u64::from(read_u32(head, at + 4, big)?),
                    u64::from(read_u32(head, at + 16, big)?),
                )
            } else {
                (read_u64(head, at + 8, big)?, read_u64(head, at + 32, big)?)
            };
            let start = usize::try_from(offset).ok()?;
            let end = start.checked_add(usize::try_from(length).ok()?)?;
            let loader = head.get(start..end)?;
            let loader = loader.split(|byte| *byte == 0).next().unwrap_or_default();
            kind = kind.worse(path_kind(loader, ELF_SYSTEM));
        }
        Some(kind)
    }
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    let Some((first, _)) = needle.split_first() else {
        return true;
    };
    data.iter()
        .enumerate()
        .any(|(index, byte)| byte == first && data.get(index..index + needle.len()) == Some(needle))
}

/// The kind of `bytes`, fed in parts of `step` bytes.
#[cfg(test)]
pub(super) fn classify(bytes: &[u8], step: usize) -> ProgramKind {
    let mut classifier = Classifier::default();
    for part in bytes.chunks(step.max(1)) {
        classifier.feed(part);
    }
    classifier.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A load command with a text: `cmd`, its size, the offset of the text, the text.
    fn text_command(cmd: u32, text: &str, offset: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&cmd.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.resize(offset as usize, 0);
        body.extend_from_slice(text.as_bytes());
        body.push(0);
        body.resize(body.len().div_ceil(8) * 8, 0);
        let size = body.len() as u32;
        body[4..8].copy_from_slice(&size.to_le_bytes());
        body
    }

    fn dylib(path: &str) -> Vec<u8> {
        text_command(LC_LOAD_DYLIB, path, 24)
    }

    /// A thin 64-bit little-endian Mach-O executable with these load commands, then some
    /// code bytes.
    fn mach(commands: &[Vec<u8>]) -> Vec<u8> {
        let all: Vec<u8> = commands.concat();
        let mut file = Vec::new();
        for word in [
            MH_MAGIC_64,
            0x0100_000c, // arm64
            0,
            2, // MH_EXECUTE
            commands.len() as u32,
            all.len() as u32,
            0,
            0,
        ] {
            file.extend_from_slice(&word.to_le_bytes());
        }
        file.extend_from_slice(&all);
        file.extend_from_slice(&[0x90; 300]);
        file
    }

    /// A universal file with these images, each at a 4096-byte boundary.
    fn fat(images: &[Vec<u8>]) -> Vec<u8> {
        let mut file = Vec::new();
        file.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        file.extend_from_slice(&(images.len() as u32).to_be_bytes());
        let mut offset = 4096u32;
        let mut placed = Vec::new();
        for image in images {
            for word in [0x0100_000c, 0, offset, image.len() as u32, 12] {
                file.extend_from_slice(&u32::to_be_bytes(word));
            }
            placed.push(offset);
            offset += (image.len() as u32).div_ceil(4096) * 4096;
        }
        for (image, at) in images.iter().zip(placed) {
            file.resize(at as usize, 0);
            file.extend_from_slice(image);
        }
        file
    }

    /// A 64-bit little-endian ELF executable with one `PT_INTERP` (when `loader` is
    /// some) and `extra` bytes after it.
    fn elf(loader: Option<&str>, extra: &[u8]) -> Vec<u8> {
        let mut file = vec![0u8; 64];
        file[..4].copy_from_slice(b"\x7fELF");
        file[4] = 2;
        file[5] = 1;
        file[6] = 1;
        file[16..18].copy_from_slice(&2u16.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[54..56].copy_from_slice(&56u16.to_le_bytes());
        file[56..58].copy_from_slice(&u16::from(loader.is_some()).to_le_bytes());
        if let Some(loader) = loader {
            let mut header = vec![0u8; 56];
            header[..4].copy_from_slice(&PT_INTERP.to_le_bytes());
            let at = (64 + 56) as u64;
            header[8..16].copy_from_slice(&at.to_le_bytes());
            header[32..40].copy_from_slice(&(loader.len() as u64 + 1).to_le_bytes());
            file.extend_from_slice(&header);
            file.extend_from_slice(loader.as_bytes());
            file.push(0);
        }
        file.extend_from_slice(extra);
        file
    }

    /// Each kind, also when the bytes come one at a time or in parts of an odd size.
    fn kind(bytes: &[u8]) -> ProgramKind {
        let whole = classify(bytes, bytes.len().max(1));
        for step in [1, 3, 7, 4096] {
            assert_eq!(classify(bytes, step), whole, "step {step}");
        }
        whole
    }

    #[test]
    fn a_mach_o_file_is_native_only_with_system_libraries() {
        let system = mach(&[
            text_command(LC_LOAD_DYLINKER, "/usr/lib/dyld", 12),
            dylib("/usr/lib/libSystem.B.dylib"),
            dylib("/System/Library/Frameworks/Security.framework/Versions/A/Security"),
        ]);
        assert_eq!(kind(&system), ProgramKind::Native);
        assert!(ProgramKind::Native.runs_from_copy() && ProgramKind::Native.can_be_kept());
        // An `@rpath` library or search path, `@executable_path`, `@loader_path`, a path
        // that is not absolute, or loader variables: relative.
        for commands in [
            vec![dylib("@rpath/libsynthetic.dylib")],
            vec![dylib("@executable_path/../lib/libsynthetic.dylib")],
            vec![text_command(LC_LOAD_WEAK_DYLIB, "@loader_path/x.dylib", 24)],
            vec![text_command(LC_RPATH, "@executable_path/../Frameworks", 12)],
            vec![dylib("libsynthetic.dylib")],
            vec![text_command(
                LC_DYLD_ENVIRONMENT,
                "DYLD_LIBRARY_PATH=/tmp",
                12,
            )],
        ] {
            let mut all = vec![dylib("/usr/lib/libSystem.B.dylib")];
            all.extend(commands);
            assert_eq!(kind(&mach(&all)), ProgramKind::NativeRelative, "{all:?}");
        }
        assert!(!ProgramKind::NativeRelative.runs_from_copy());
        assert!(!ProgramKind::NativeRelative.can_be_kept());
        // A library outside the system folders, or a way out of them: linked.
        for path in [
            "/opt/homebrew/opt/synthetic/lib/libsynthetic.dylib",
            "/usr/lib/../../Users/synthetic/lib.dylib",
            "/usr/local/lib/libsynthetic.dylib",
        ] {
            let all = [dylib("/usr/lib/libSystem.B.dylib"), dylib(path)];
            assert_eq!(kind(&mach(&all)), ProgramKind::NativeLinked, "{path}");
        }
        let loader = mach(&[text_command(LC_LOAD_DYLINKER, "/tmp/dyld", 12)]);
        assert_eq!(kind(&loader), ProgramKind::NativeLinked);
        assert!(ProgramKind::NativeLinked.runs_from_copy());
        assert!(!ProgramKind::NativeLinked.can_be_kept());
    }

    #[test]
    fn a_universal_file_is_as_strict_as_its_strictest_image() {
        let native = mach(&[dylib("/usr/lib/libSystem.B.dylib")]);
        let relative = mach(&[dylib("@rpath/libsynthetic.dylib")]);
        assert_eq!(
            kind(&fat(&[native.clone(), native.clone()])),
            ProgramKind::Native
        );
        assert_eq!(
            kind(&fat(&[native.clone(), relative])),
            ProgramKind::NativeRelative
        );
        // An image past the end, an image inside the header, or a broken image: other.
        let mut short = fat(&[native.clone(), native.clone()]);
        short.truncate(4096 + 16);
        assert_eq!(kind(&short), ProgramKind::Other);
        let mut inside = fat(std::slice::from_ref(&native));
        inside[16..20].copy_from_slice(&8u32.to_be_bytes());
        assert_eq!(kind(&inside), ProgramKind::Other);
        let mut broken = fat(&[native]);
        broken[4096] ^= 0xff;
        assert_eq!(kind(&broken), ProgramKind::Other);
        // A Java class file has the same first bytes and a version above 16.
        let mut class = FAT_MAGIC.to_be_bytes().to_vec();
        class.extend_from_slice(&[0, 0, 0, 52, 1, 2, 3]);
        assert_eq!(kind(&class), ProgramKind::Other);
    }

    #[test]
    fn an_elf_file_is_native_with_a_system_loader_and_no_origin() {
        assert_eq!(kind(&elf(None, &[0; 100])), ProgramKind::Native);
        for loader in ["/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"] {
            assert_eq!(kind(&elf(Some(loader), &[0; 100])), ProgramKind::Native);
        }
        let brew = elf(Some("/home/linuxbrew/.linuxbrew/lib/ld.so"), &[]);
        assert_eq!(kind(&brew), ProgramKind::NativeLinked);
        // `$ORIGIN` anywhere, also across two parts.
        let mut far = elf(Some("/lib/ld-linux-aarch64.so.1"), &[0x41; 70_000]);
        far.extend_from_slice(b"$ORIGIN/../lib");
        assert_eq!(kind(&far), ProgramKind::NativeRelative);
        // Headers that do not fit: other.
        let mut cut = elf(Some("/lib64/ld-linux-x86-64.so.2"), &[]);
        cut.truncate(100);
        assert_eq!(kind(&cut), ProgramKind::Other);
    }

    #[test]
    fn a_script_or_an_unknown_file_is_other() {
        for bytes in [
            &b"#!/bin/sh\nprintf synthetic\n"[..],
            b"",
            b"\x7fEL",
            b"MZ\x90\x00",
            b"\xcf\xfa\xed\xfe",
        ] {
            assert_eq!(kind(bytes), ProgramKind::Other, "{bytes:?}");
        }
        assert!(!ProgramKind::Other.runs_from_copy() && !ProgramKind::Other.can_be_kept());
        // Load commands larger than the limit.
        let mut large = mach(&[dylib("/usr/lib/libSystem.B.dylib")]);
        large[20..24].copy_from_slice(&((MAX_COMMAND_BYTES + 1) as u32).to_le_bytes());
        assert_eq!(kind(&large), ProgramKind::Other);
    }

    /// The programs of this system that every test machine has are native.
    #[test]
    fn system_programs_are_native() {
        for path in ["/bin/echo", "/usr/bin/env"] {
            let bytes = std::fs::read(path).expect("system program");
            assert_eq!(kind(&bytes), ProgramKind::Native, "{path}");
        }
    }
}
