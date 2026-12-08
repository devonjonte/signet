use crate::params::{CTX_KEYGEN_KEY, CTX_MIX, CTX_NEXT_SEED, CTX_RUN_KEY, N, derive_key, ensure_init, first_n};
use blake3_servil_core::{Mode, convenience};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

pub(crate) const SEED_FILE_LEN: usize = 32;

/// Fill 32 bytes from the OS cryptographic randomness source (`getrandom(2)` on Linux,
/// `getentropy(2)` on macOS). Fails closed on any error or incomplete fill.
#[allow(unsafe_code)]
pub(crate) fn read_os_randomness() -> io::Result<[u8; 32]> {
    let mut bytes = [0u8; 32];

    #[cfg(target_os = "linux")]
    {
        // Sound: standard Linux libc `getrandom(2)` signature (`ssize_t getrandom(void *, size_t, unsigned int)`).
        unsafe extern "C" {
            fn getrandom(buf: *mut u8, buflen: usize, flags: u32) -> isize;
        }
        let mut filled = 0usize;
        while filled < bytes.len() {
            let rem = bytes.len() - filled;
            // Sound: `bytes[filled..]` is valid writable memory of length `rem`; `flags = 0`
            // blocks only until the kernel CSPRNG is initialized.
            let n = unsafe { getrandom(bytes.as_mut_ptr().add(filled), rem, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let got = usize::try_from(n).expect("checked n >= 0");
            if got == 0 || got > rem {
                return Err(io::Error::other("OS getrandom(2) returned invalid byte count"));
            }
            filled += got;
        }
        Ok(bytes)
    }

    #[cfg(target_os = "macos")]
    {
        // Sound: standard macOS libSystem `getentropy(2)` signature (`int getentropy(void *, size_t)`).
        unsafe extern "C" {
            fn getentropy(buf: *mut u8, buflen: usize) -> i32;
        }
        // Sound: `bytes` is valid writable memory of length 32 (<= 256, the macOS `getentropy` limit).
        let rc = unsafe { getentropy(bytes.as_mut_ptr(), bytes.len()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(bytes)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        compile_error!("blincs `std` requires Linux (`getrandom(2)`) or macOS (`getentropy(2)`); for bare-metal targets build with `default-features = false`")
    }
}

/// Capture opaque local diversification bytes from the system monotonic clock (`Instant::hash`).
pub(crate) fn read_monotonic_clock() -> Vec<u8> {
    struct Collect(Vec<u8>);
    impl Hasher for Collect {
        fn write(&mut self, bytes: &[u8]) {
            self.0.extend_from_slice(bytes);
        }
        fn finish(&self) -> u64 {
            0
        }
    }
    let mut c = Collect(Vec::with_capacity(16));
    Instant::now().hash(&mut c);
    assert!(!c.0.is_empty(), "monotonic clock yielded no bytes");
    c.0
}

/// Pure state-mixing function (`SPEC.md`, "Signer randomness").
/// Mixes optional prior persisted salt, OS randomness, process ID, and monotonic clock bytes.
pub(crate) fn mix_pool(prior_salt: Option<&[u8; SEED_FILE_LEN]>, system: &[u8; 32], pid: u32, clock: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(1 + SEED_FILE_LEN + 32 + 4 + clock.len());
    match prior_salt {
        Some(salt) => {
            material.push(u8::try_from(SEED_FILE_LEN).unwrap());
            material.extend_from_slice(salt);
        }
        None => material.push(0),
    }
    material.extend_from_slice(system);
    material.extend_from_slice(&pid.to_le_bytes());
    material.extend_from_slice(clock);
    derive_key(CTX_MIX, &material)
}

pub(crate) fn expand_pool(pool: &[u8; 32]) -> ([u8; SEED_FILE_LEN], [u8; 32], [u8; 32]) {
    (derive_key(CTX_NEXT_SEED, pool), derive_key(CTX_RUN_KEY, pool), derive_key(CTX_KEYGEN_KEY, pool))
}

pub(crate) fn read_exact_seed(file: &mut impl Read) -> io::Result<[u8; SEED_FILE_LEN]> {
    let mut buf = [0u8; SEED_FILE_LEN + 1];
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                assert!(n <= buf.len() - filled);
                filled += n;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if filled != SEED_FILE_LEN {
        return Err(io::Error::new(ErrorKind::InvalidData, "BLINCS randomness state file must be exactly 32 bytes"));
    }
    Ok(buf[..SEED_FILE_LEN].try_into().unwrap())
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv32", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "s390x")
))]
const O_NOFOLLOW: i32 = 0o0040_0000;
#[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
const O_NOFOLLOW: i32 = 0o0010_0000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "arm",
        target_arch = "aarch64"
    )
))]
const ELOOP: i32 = 40;
#[cfg(target_os = "macos")]
const ELOOP: i32 = 62;

fn open_private_regular_file(path: &Path) -> io::Result<File> {
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "arm",
                target_arch = "aarch64"
            )
        )
    ))]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path).map_err(|e| {
            if e.raw_os_error() == Some(ELOOP) { io::Error::new(ErrorKind::InvalidInput, "BLINCS randomness state path must not be a symlink") } else { e }
        })?
    };
    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "arm",
                target_arch = "aarch64"
            )
        )
    )))]
    let file = {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "BLINCS randomness state path must not be a symlink"));
        }
        File::open(path)?
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(ErrorKind::InvalidInput, "BLINCS randomness state path must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "BLINCS randomness state file must have no group or world permission bits"));
        }
    }
    Ok(file)
}

fn parent_dir(path: &Path) -> io::Result<&Path> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(ErrorKind::InvalidInput, "BLINCS randomness state path has no parent directory"));
    };
    Ok(if parent.as_os_str().is_empty() { Path::new(".") } else { parent })
}

fn temp_sibling_path(path: &Path) -> io::Result<PathBuf> {
    let parent = parent_dir(path)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("blincs-salt");
    let nonce = first_n(&read_os_randomness()?);
    let mut suffix = String::with_capacity(2 * N);
    for &b in &nonce {
        use std::fmt::Write;
        write!(&mut suffix, "{b:02x}").unwrap();
    }
    Ok(parent.join(format!(".{name}.{suffix}.tmp")))
}

fn write_temp_seed(tmp: &Path, seed: &[u8; SEED_FILE_LEN], sync: bool) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp)?;
    if let Err(e) = f.write_all(seed).and_then(|()| if sync { f.sync_all() } else { Ok(()) }) {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

struct RatchetState {
    run_key: [u8; 32],
    keygen_key: [u8; 32],
    count: u64,
}

/// Thread-safe (`Send + Sync`) per-process signer randomness handle backed by a private 32-byte
/// state file (`0600` on Unix).
///
/// Provision the state file once with [`Randomness::create`], then call [`Randomness::initialize`]
/// on every process startup (which reads the file, mixes in fresh OS randomness, and atomically
/// replaces the file with a new 32-byte successor). One `Randomness` handle can be shared across
/// threads via `Arc` or `&`.
///
/// On every signing call, `blincs` draws 32 fresh bytes from the OS CSPRNG (panicking if the OS
/// reports an error), mixes them into a ratcheting in-memory key (overwriting the key on every
/// draw for forward secrecy), and derives per-signature randomness. Re-initialize via
/// [`Randomness::initialize`] in child processes after `fork()` or after restoring a VM snapshot.
pub struct Randomness {
    state: Mutex<RatchetState>,
}

impl fmt::Debug for Randomness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Randomness { .. }")
    }
}

impl Randomness {
    /// Create a new private 32-byte randomness state file at `path` (`0600` on Unix) durably.
    ///
    /// Fails with `AlreadyExists` if `path` already exists, never overwriting an existing state
    /// file or unrelated path. Stages the complete 32-byte file, syncs it, publishes atomically
    /// via no-replace `hard_link`, removes the staging link, and syncs the parent directory.
    pub fn create(path: impl AsRef<Path>) -> io::Result<()> {
        ensure_init();
        let path = path.as_ref();
        let pool = mix_pool(None, &read_os_randomness()?, std::process::id(), &read_monotonic_clock());
        let next_seed = derive_key(CTX_NEXT_SEED, &pool);

        let tmp = temp_sibling_path(path)?;
        write_temp_seed(&tmp, &next_seed, true)?;
        let link_res = fs::hard_link(&tmp, path);
        let _ = fs::remove_file(&tmp);
        link_res?;

        File::open(parent_dir(path)?)?.sync_all()
    }

    /// Read the existing 32-byte state file at `path`, mix it with OS randomness (`getrandom`),
    /// the process ID, and the monotonic clock, atomically rotate `path` to a fresh 32-byte
    /// successor via sibling temp file + `rename` (no locks, last-writer-wins under concurrent
    /// startups), and return the in-memory generator.
    ///
    /// Rejects missing paths, symlinks, non-regular files, files with group/world permission bits
    /// (`mode & 0o077 != 0` on Unix), and files whose length is not exactly 32 bytes. Runtime
    /// rotation prioritizes lock-free atomic replacement over `fsync`; on crash before writeback,
    /// the prior 32-byte state file remains intact and is re-mixed with fresh OS entropy on restart.
    pub fn initialize(path: impl AsRef<Path>) -> io::Result<Self> {
        ensure_init();
        let path = path.as_ref();
        let mut f = open_private_regular_file(path)?;
        let prior = read_exact_seed(&mut f)?;
        drop(f);

        let pool = mix_pool(Some(&prior), &read_os_randomness()?, std::process::id(), &read_monotonic_clock());
        let (next_seed, run_key, keygen_key) = expand_pool(&pool);

        let tmp = temp_sibling_path(path)?;
        write_temp_seed(&tmp, &next_seed, false)?;
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }

        Ok(Self { state: Mutex::new(RatchetState { run_key, keygen_key, count: 0 }) })
    }

    #[cfg(test)]
    pub(crate) fn from_keys_at(run_key: [u8; 32], keygen_key: [u8; 32], start: u64) -> Self {
        Self { state: Mutex::new(RatchetState { run_key, keygen_key, count: start }) }
    }

    fn ratchet_draw(&self, for_keygen: bool, os_bytes: [u8; 32]) -> [u8; 32] {
        ensure_init();
        let mut st = self.state.lock().expect("randomness state poisoned");
        let counter = st.count;
        st.count = st.count.checked_add(1).expect("randomness draw counter exhausted");
        let mut input = [0u8; 40];
        input[..32].copy_from_slice(&os_bytes);
        input[32..40].copy_from_slice(&counter.to_le_bytes());
        let key = if for_keygen { &mut st.keygen_key } else { &mut st.run_key };
        let mut out = [0u8; 64];
        convenience::hash_xof(Mode::Keyed(key), &input).fill(&mut out);
        key.copy_from_slice(&out[..32]);
        out[32..64].try_into().unwrap()
    }

    pub(crate) fn draw_with_os(&self, os_result: io::Result<[u8; 32]>) -> [u8; 32] {
        let os_bytes = os_result.expect("BLINCS: OS cryptographic randomness failed");
        self.ratchet_draw(false, os_bytes)
    }

    /// Draw a fresh 32-byte per-imprint `opt_rand` by mixing fresh OS cryptographic randomness
    /// into the fast-key-erasure ratcheting `run_key`. Panics fail-closed if the OS RNG fails
    /// (`BLINCS_SPEC.tex` §5.2 R2).
    pub(crate) fn draw(&self) -> [u8; 32] {
        self.draw_with_os(read_os_randomness())
    }

    /// Draw a domain-separated 32-byte value for [`crate::Signet::generate`], mixing fresh OS
    /// cryptographic randomness into the ratcheting `keygen_key` and returning any OS RNG error.
    pub(crate) fn draw_for_keygen(&self) -> io::Result<[u8; 32]> {
        let os_bytes = read_os_randomness()?;
        Ok(self.ratchet_draw(true, os_bytes))
    }

    #[cfg(test)]
    pub(crate) fn draw_for_keygen_with_os(&self, os_bytes: [u8; 32]) -> [u8; 32] {
        self.ratchet_draw(true, os_bytes)
    }

    #[cfg(test)]
    pub(crate) fn run_key_snapshot(&self) -> [u8; 32] {
        self.state.lock().unwrap().run_key
    }
}
