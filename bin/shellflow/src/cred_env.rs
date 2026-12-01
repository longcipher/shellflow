//! `shellflow cred-env` — target-side credential helpers.
//!
//! These subcommands run **on the target host** (the binary is installed once
//! per host by a deploy playbook). They are deliberately self-contained: no
//! age identities, no network, no playbook parsing — only
//! `$CREDENTIALS_DIRECTORY` (systemd), the environment a playbook block
//! injected, and `systemd-creds` (which owns the host-key encryption format).
//!
//! | Subcommand | Replaces |
//! |---|---|
//! | `exec <cmd>` | the per-service `bin/<svc>-start` export loop |
//! | `render <tmpl> <out>` | the per-service tmpfs config heredoc |
//! | `credstore-install <svc>` | the deploy-time credential re-seal loop |
//!
//! The bash fallback (`shellflow emit cred-env`) implements the same
//! semantics for targets that cannot host the binary; the integration tests
//! run both against one shared fixture set.

use std::{
    collections::HashMap,
    env,
    ffi::OsStr,
    fs,
    io::{IsTerminal as _, Write as _},
    os::unix::{ffi::OsStrExt as _, process::CommandExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use eyre::{Context, Result, bail, eyre};
use sha2::{Digest as _, Sha256};

use crate::{cli::CredEnvCmd, fsx::write_secret_file};

/// `systemd` sets this for units that declare credentials.
const CREDENTIALS_DIRECTORY: &str = "CREDENTIALS_DIRECTORY";
/// `shellflow @secrets` exports this space-separated key list into blocks.
const SECRET_KEYS_VAR: &str = "LT_SECRET_KEYS";
/// Default root of the per-service host-key-bound credential store.
const DEFAULT_STORE_ROOT: &str = "/etc/credstore.encrypted";

/// Run a `cred-env` subcommand.
///
/// # Errors
///
/// Propagates I/O, template, and `systemd-creds` failures.
pub(crate) fn run(cmd: &CredEnvCmd) -> Result<()> {
    match cmd {
        CredEnvCmd::Exec(args) => exec(&args.command),
        CredEnvCmd::Render(args) => render(&args.template, &args.output),
        CredEnvCmd::CredstoreInstall(args) => {
            credstore_install(&args.service, args.store_dir.as_deref()).map(|_| ())
        }
    }
}

/// True for `[a-z][a-z0-9-]*` without `--`: service names become a directory
/// component, so `.`, `..`, `/`, whitespace, and leading `-` are rejected.
pub(crate) fn is_valid_service_name(name: &str) -> bool {
    if name.is_empty() || name.contains("--") {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// True for `[A-Za-z_][A-Za-z0-9_]*` — the exact shape `parse_env_file`
/// accepts, so credential filenames can only ever be valid variable names.
pub(crate) fn is_valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// One credential: filename (the variable name) and its raw bytes.
struct Credential {
    name: String,
    bytes: Vec<u8>,
}

/// The credential directory, or fail closed.
///
/// `$CREDENTIALS_DIRECTORY` is set by systemd for every unit that declares
/// credentials, so an unset (or non-directory) value means the unit declared
/// none — running `cred-env` then is a misconfiguration, not a no-op.
fn credential_dir() -> Result<PathBuf> {
    let dir = env::var_os(CREDENTIALS_DIRECTORY).unwrap_or_default();
    if dir.is_empty() {
        bail!("cred-env: ${CREDENTIALS_DIRECTORY} is not set (no credentials imported?)");
    }
    let path = PathBuf::from(dir);
    if !path.is_dir() {
        bail!("cred-env: ${CREDENTIALS_DIRECTORY} `{}` is not a directory", path.display());
    }
    Ok(path)
}

/// Read the credential directory into credential pairs (sorted by name).
///
/// # Errors
///
/// Returns when `$CREDENTIALS_DIRECTORY` is unset or unreadable, or when a
/// credential file cannot be read.
fn load_credentials() -> Result<Vec<Credential>> {
    let dir = credential_dir()?;
    let mut out: Vec<Credential> = Vec::new();
    let entries = fs::read_dir(&dir).wrap_err_with(|| {
        format!("cred-env: cannot read ${CREDENTIALS_DIRECTORY} `{}`", dir.display())
    })?;
    for entry in entries {
        let entry = entry.wrap_err("cred-env: cannot read credential directory entry")?;
        // Mirror the bash fallback (`[ -f "$f" ] || continue`): skip
        // subdirectories and other non-regular files instead of failing.
        let file_type = entry.file_type().wrap_err("cred-env: cannot stat credential entry")?;
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_valid_var_name(&name) {
            continue;
        }
        let bytes = fs::read(entry.path())
            .wrap_err_with(|| format!("cred-env: cannot read credential `{name}`"))?;
        out.push(Credential { name, bytes });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Credential values as strings, for template rendering.
///
/// # Errors
///
/// Names the credential when its bytes are not valid UTF-8 — a config
/// template is text, so a non-UTF-8 value cannot be substituted safely.
fn credential_strings(creds: &[Credential]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(creds.len());
    for cred in creds {
        let value = String::from_utf8(cred.bytes.clone())
            .map_err(|_| eyre!("cred-env: credential `{}` is not valid UTF-8", cred.name))?;
        out.push((cred.name.clone(), value));
    }
    Ok(out)
}

/// Export every credential as an env var (filename = variable name) and exec
/// the command. Never returns on success: `exec` replaces this process, so
/// systemd's main PID, signals, and supervision all apply to the real
/// program.
///
/// # Errors
/// Returns when the command cannot be spawned or `exec` fails.
pub(crate) fn exec(command: &[String]) -> Result<()> {
    let Some((program, args)) = command.split_first() else {
        bail!("cred-env exec: missing command");
    };
    let creds = load_credentials()?;
    let mut cmd = Command::new(program);
    cmd.args(args);
    for cred in &creds {
        // Env values may hold arbitrary bytes, so stay in `OsStr` land.
        cmd.env(&cred.name, OsStr::from_bytes(&cred.bytes));
    }
    let error = cmd.exec();
    // `exec` only returns on failure.
    Err(eyre!("cred-env exec {program}: {error}"))
}

/// Render `${KEY}` placeholders from `$CREDENTIALS_DIRECTORY` into `output`.
///
/// Fails closed: if any referenced credential is missing (or not valid
/// UTF-8), nothing is written — a service must never start with a
/// half-substituted config.
///
/// # Errors
///
/// Returns on unreadable template/credentials, non-UTF-8 values, missing
/// keys, or I/O failures.
pub(crate) fn render(template: &Path, output: &Path) -> Result<()> {
    let content = fs::read_to_string(template)
        .wrap_err_with(|| format!("cred-env: cannot read template `{}`", template.display()))?;
    let creds = load_credentials()?;
    let values = credential_strings(&creds)?;
    let map: HashMap<String, String> = values.into_iter().collect();
    let rendered =
        shellflow_core::render_template(&content, &map).map_err(|err| eyre!("cred-env: {err}"))?;
    write_secret_file(output, rendered.as_bytes())
}

/// Where `credstore_install` did the work.
///
/// The privileged path re-executes this binary under sudo. The elevated child
/// seals the store in its own process; the parent must know that happened so
/// it can continue with caller-side checks instead of sealing again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstallPath {
    /// The calling process had write access and sealed the store itself.
    InPlace,
    /// An elevated child sealed the store; the caller must not seal again.
    Delegated,
}

/// Install the environment's credentials into a per-service host-key-bound
/// store (`/etc/credstore.encrypted/<SVC>/<KEY>` by default).
///
/// Mirrors the playbook contract: the store is cleared first (so rotation and
/// key removal take effect), then every key in `$LT_SECRET_KEYS` is sealed
/// with `systemd-creds encrypt --with-key=host`. Values travel on stdin —
/// never argv, never a file.
///
/// An **unset** `$LT_SECRET_KEYS` is a caller error (the store would be wiped
/// for nothing); a **set-but-empty** list is an explicit "this service has no
/// credentials" and clears the store.
///
/// Privilege handling: writing the store needs root. When invoked
/// unprivileged, the command re-executes itself under
/// `sudo --preserve-env=<exact key list>` — only `LT_SECRET_KEYS` and the
/// credential values cross the boundary (never `sudo -E`, which would leak
/// the whole playbook environment into root). Playbooks call it as plain
/// `sudo shellflow cred-env credstore-install <svc>`.
///
/// # Errors
///
/// Returns when a key is missing or empty in the environment, when its name
/// is invalid, or when any `sudo`/`systemd-creds` invocation fails.
pub(crate) fn credstore_install(service: &str, store_dir: Option<&Path>) -> Result<InstallPath> {
    if !is_valid_service_name(service) {
        // Service names become a directory component; keep them strict so `.`
        // (which resolves to the store root) or `a/b` can never cause the
        // `find -delete` below to wipe other services.
        bail!("cred-env credstore-install: unsafe service name `{service}`");
    }
    let Some(raw_keys) = env::var_os(SECRET_KEYS_VAR) else {
        bail!(
            "cred-env credstore-install: ${SECRET_KEYS_VAR} is not set — run inside a \
             shellflow `@secrets` block (a set-but-empty list clears the store)"
        );
    };
    let keys: Vec<String> =
        raw_keys.to_string_lossy().split_whitespace().map(ToOwned::to_owned).collect();
    for key in &keys {
        if !is_valid_var_name(key) {
            bail!("cred-env credstore-install: invalid credential key `{key}`");
        }
    }
    // Privilege boundary: the store is root-only. Instead of `sudo -E`
    // (which would leak the whole playbook environment into root), values
    // are piped to a re-executed self over stdin — never argv, never env.
    let path = ensure_elevation(service, store_dir, &keys)?;
    if path == InstallPath::InPlace {
        seal_into_store(service, store_dir, &keys)?;
    }
    Ok(path)
}

/// The file inside the credential store that records the fingerprint of the
/// values last sealed into it.
///
/// It lives *inside* the store: a store that was removed (or replaced) takes
/// its fingerprint with it, so the next install re-seals instead of trusting
/// a fingerprint that describes a store that no longer exists.
const FINGERPRINT_FILE: &str = ".seal-fingerprint";

/// Per-credential ciphertext digests recorded after a successful seal.
///
/// The fingerprint only describes the inputs; without this manifest a
/// corrupted or swapped-back ciphertext keeps the same names and fingerprint
/// and is never re-sealed.
const MANIFEST_FILE: &str = ".seal-manifest";

/// systemd's host key for `systemd-creds --with-key=host`. It is root-only and
/// lives in `/var/lib`, not `/etc/systemd`: a store sealed with a *different*
/// host key is unreadable whatever the values are.
const HOST_KEY_PATH: &str = "/var/lib/systemd/credential.secret";

/// A fingerprint of the credentials about to be sealed.
///
/// It covers three things, because any of them changing invalidates the
/// store:
///
/// * the values themselves (a rotated value must be re-sealed),
/// * the host key (a store sealed with another host key cannot be read),
/// * the names of the files in the store (a store that lost a file must be rebuilt, not trusted).
///
/// The host key is passed in by the caller, which reads it after elevation:
/// the fingerprint must never depend on a path the process cannot actually
/// read, and tests can prove a rotated key invalidates it.
fn seal_fingerprint(keys: &[String], host_key: &[u8]) -> Result<String> {
    let mut hasher = Sha256::new();
    // Sort first: a reordered `LT_SECRET_KEYS` list describes the same store
    // and must not trigger an expensive re-seal.
    let mut names: Vec<String> = keys.to_vec();
    names.sort();
    for key in &names {
        let value = std::env::var(key).unwrap_or_default();
        hasher.update(key.as_bytes());
        hasher.update(b"=");
        hasher.update(value.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"host-key:");
    hasher.update(Sha256::digest(host_key));
    for name in names {
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
    }

    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

/// Whether the store already holds exactly these credentials.
///
/// The recorded fingerprint says the values did not change; the file listing
/// says the store was not tampered with. Both must hold.
fn store_is_current(store: &Path, keys: &[String], fingerprint: &str) -> bool {
    if !fs::read_to_string(store.join(FINGERPRINT_FILE))
        .is_ok_and(|current| current.trim() == fingerprint)
    {
        return false;
    }
    let manifest = match fs::read_to_string(store.join(MANIFEST_FILE)) {
        Ok(manifest) => manifest,
        Err(_) => return false,
    };
    let mut recorded: Vec<(String, String)> = Vec::new();
    for line in manifest.lines() {
        let Some((name, digest)) = line.split_once(' ') else {
            return false;
        };
        recorded.push((name.to_string(), digest.to_string()));
    }
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(store) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != FINGERPRINT_FILE && name != MANIFEST_FILE {
                names.push(name);
            }
        }
    }
    names.sort();
    let mut expected: Vec<String> = keys.to_vec();
    expected.sort();
    if names != expected {
        return false;
    }
    // A restored or damaged ciphertext keeps its name but not its bytes.
    recorded.into_iter().all(|(name, digest)| {
        fs::read(store.join(&name)).is_ok_and(|bytes| hex_digest(&bytes) == digest)
    })
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in Sha256::digest(bytes) {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Record the digests of the newly sealed ciphertexts.
fn record_manifest(store: &Path, keys: &[String]) {
    let mut out = String::new();
    for key in keys {
        if let Ok(bytes) = fs::read(store.join(key)) {
            out.push_str(&format!("{key} {}\n", hex_digest(&bytes)));
        }
    }
    let _ = crate::fsx::write_secret_file(&store.join(MANIFEST_FILE), out.as_bytes());
}

/// Record the fingerprint of the values now in the store.
fn record_fingerprint(store: &Path, fingerprint: &str) {
    // A failure here only costs the next install one extra seal.
    let _ = crate::fsx::write_secret_file(&store.join(FINGERPRINT_FILE), fingerprint.as_bytes());
}

/// Remove a staging or retired credential tree, reporting a failure.
///
/// The staging tree holds **plaintext** credentials until it is sealed, so a
/// failed removal is not a detail to swallow: it is a leftover the operator has
/// to know about. `NotFound` is the common case (nothing to clean) and stays
/// quiet.
fn discard_tree(path: &std::path::Path) {
    if let Err(err) = std::fs::remove_dir_all(path) &&
        err.kind() != std::io::ErrorKind::NotFound
    {
        crate::ui::warn(
            &format!("cannot remove credential staging `{}`: {err}", path.display()),
            &None,
        );
    }
}

/// Atomic staging-swap installer shared by the env path
/// (`credstore-install`) and the piped-bundle path (`__seal-bundle`).
fn seal_into_store(service: &str, store_dir: Option<&Path>, keys: &[String]) -> Result<()> {
    let default_store = format!("{DEFAULT_STORE_ROOT}/{service}");
    let store = store_dir.map_or_else(|| PathBuf::from(&default_store), Path::to_path_buf);
    // Build the whole new store beside the live one, then swap it in. The
    // previous behaviour cleared `/etc/credstore.encrypted/<svc>/` first, so a
    // failure part-way through (full disk, missing `systemd-creds`, expired
    // sudo) left the service with an empty or half-written credential store
    // and every unit depending on it broken.
    let store = PathBuf::from(&store);
    let staging = store.with_file_name(format!(
        "{}.new",
        store.file_name().map_or_else(|| "store".into(), |n| n.to_string_lossy().into_owned())
    ));

    sudo(&["install", "-d", "-m", "0700", &store.to_string_lossy()])?;

    // Sealing is the expensive part of an install: one host-key crypto
    // operation per credential. When the store already holds exactly these
    // credentials, re-sealing it would burn that work to produce the same
    // result, so the install is skipped. The host key is root-only and is
    // read after elevation; if it cannot be read, no fingerprint is trustworthy
    // (a wrong path once left stores bound to a rotated key, which only failed
    // at the next boot), so re-seal instead of trusting the cache.
    let fingerprint = match fs::read(HOST_KEY_PATH) {
        Ok(host_key) => Some(seal_fingerprint(keys, &host_key)?),
        Err(err) => {
            crate::ui::warn(
                &format!(
                    "cred-env: cannot read host key `{HOST_KEY_PATH}` ({err}); re-sealing \
                     without the fingerprint cache"
                ),
                &None,
            );
            None
        }
    };
    if let Some(fingerprint) = &fingerprint &&
        store_is_current(&store, keys, fingerprint)
    {
        return Ok(());
    }

    discard_tree(&staging);
    sudo(&["install", "-d", "-m", "0700", &staging.to_string_lossy()])?;

    let seal_result = seal_all(keys, &staging);
    if let Err(err) = seal_result {
        // The live store was never touched; drop the partial staging tree.
        discard_tree(&staging);
        return Err(err);
    }

    // Every credential is sealed: swap the staging tree and the live store.
    // Where the platform supports an atomic exchange, the two paths are
    // swapped in one syscall — there is no window in which the credential
    // store does not exist, so a unit that starts during the swap still
    // finds its credentials. Elsewhere the store is renamed aside and the
    // staging tree renamed into place; the failure paths restore the
    // previous store, so the residual is a very short availability gap
    // rather than a data-loss risk.
    if exchange_dirs(&staging, &store) {
        discard_tree(&staging);
        if let Some(fingerprint) = &fingerprint {
            record_fingerprint(&store, fingerprint);
            record_manifest(&store, keys);
        }
        return Ok(());
    }

    let retired = store.with_file_name(format!(
        "{}.old",
        store.file_name().map_or_else(|| "store".into(), |n| n.to_string_lossy().into_owned())
    ));
    discard_tree(&retired);
    let had_previous = store.exists();
    if had_previous && fs::rename(&store, &retired).is_err() {
        discard_tree(&staging);
        bail!(
            "cred-env credstore-install: cannot retire the previous store at `{}`",
            store.display()
        );
    }
    if let Err(err) = fs::rename(&staging, &store) {
        // Put the previous store back so the service is never left without one.
        if had_previous {
            let _ = fs::rename(&retired, &store);
        }
        discard_tree(&staging);
        bail!(
            "cred-env credstore-install: cannot install the new store at `{}`: {err}",
            store.display()
        );
    }
    discard_tree(&retired);
    if let Some(fingerprint) = &fingerprint {
        record_fingerprint(&store, fingerprint);
        record_manifest(&store, keys);
    }
    Ok(())
}

/// Exchange two directories atomically, if the platform supports it.
///
/// Returns `false` when the exchange is unavailable or failed, in which case
/// the caller falls back to the two-rename swap. `nix::fcntl::renameat2` is
/// only exposed for gnu targets; the shipped musl helper uses that fallback.
fn exchange_dirs(a: &Path, b: &Path) -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use nix::fcntl::RenameFlags;

        let (Some(parent), Some(a_name), Some(b_name)) = (a.parent(), a.file_name(), b.file_name())
        else {
            return false;
        };
        if a.parent() != b.parent() {
            return false;
        }
        // A directory fd avoids `AT_FDCWD` and keeps the call safe: no
        // `unsafe` is needed anywhere in this crate.
        let Ok(dir) = fs::File::open(parent) else {
            return false;
        };
        nix::fcntl::renameat2(&dir, a_name, &dir, b_name, RenameFlags::RENAME_EXCHANGE).is_ok()
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        // Atomic exchange is a Linux extension. Elsewhere the caller falls
        // back to the two-rename swap, whose failure paths restore the
        // previous store. `Path::exists` is not `const`, which keeps this
        // function out of the `const fn` candidate set.
        let _ = a.exists() && b.exists();
        false
    }
}

/// Re-execute `credstore-install` under `sudo` when the store is not directly
/// writable, preserving exactly `LT_SECRET_KEYS` plus the listed credential
/// values — and nothing else (never `sudo -E`, whose whole-environment
/// preservation is broader than necessary). Writable stores (tests,
/// already-root runs) pass through untouched, so this is a no-op unless
/// elevation is actually needed. Playbooks call it WITHOUT sudo:
/// `shellflow cred-env credstore-install <svc>` (no `sudo -E`, no `sudo`).
/// A marker variable prevents re-exec loops if `sudo` fails to elevate.
const ELEVATED_MARKER: &str = "SHELLFLOW_CREDSTORE_ELEVATED";

fn ensure_elevation(
    service: &str,
    store_dir: Option<&Path>,
    keys: &[String],
) -> Result<InstallPath> {
    if nix::unistd::Uid::effective().is_root() {
        return Ok(InstallPath::InPlace);
    }
    if env::var_os(ELEVATED_MARKER).is_some() {
        bail!("cred-env credstore-install: elevation failed (still unprivileged)");
    }
    let store = store_dir.map_or_else(
        || PathBuf::from(format!("{DEFAULT_STORE_ROOT}/{service}")),
        Path::to_path_buf,
    );
    // Probe writability (not mere existence: `create_dir_all` succeeds on
    // an existing root-owned directory even when we cannot write into it).
    //
    // Creating the store during the probe is safe here: the deploy user
    // already holds `sudo` over `credstore-install`, so they can already
    // write any credential into the store — a user-owned directory grants no
    // additional capability. The default layout
    // (`/etc/credstore.encrypted/<svc>`) has a root-owned parent, so
    // `create_dir_all` fails with `PermissionDenied` and the store is
    // created by `sudo install -d` instead.
    let probe = store.join(format!(".writetest-{}", std::process::id()));
    match fs::create_dir_all(&store).and_then(|()| fs::write(&probe, b"")) {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            return Ok(InstallPath::InPlace);
        }
        Err(err) if err.kind() != std::io::ErrorKind::PermissionDenied => {
            return Err(err)
                .wrap_err_with(|| format!("cred-env: cannot access store `{}`", store.display()));
        }
        Err(_) => {}
    }
    let mut preserve = String::from(SECRET_KEYS_VAR);
    for key in keys {
        preserve.push(',');
        preserve.push_str(key);
    }
    // `env_reset` drops variables not listed here, so the loop guard must be
    // preserved explicitly or a sudoers rule that does not elevate to root
    // would re-exec sudo forever.
    preserve.push(',');
    preserve.push_str(ELEVATED_MARKER);
    let exe = env::current_exe().wrap_err("cred-env: cannot locate own binary")?;
    let mut cmd = Command::new("sudo");
    no_prompt(&mut cmd);
    cmd.arg(format!("--preserve-env={preserve}"));
    cmd.arg(exe).arg("cred-env").arg("credstore-install").arg(service);
    if let Some(dir) = store_dir {
        cmd.arg("--store-dir").arg(dir);
    }
    cmd.env(ELEVATED_MARKER, "1");
    // Values travel in the preserved environment (never argv). A piped stdin
    // is never handed to `sudo` as a password: `no_prompt` passes `-n` there.
    let status =
        cmd.status().wrap_err("cred-env credstore-install: cannot run `sudo` for elevation")?;
    if !status.success() {
        bail!("cred-env credstore-install: elevated install failed (status {status})");
    }
    Ok(InstallPath::Delegated)
}

/// Seal every key in `keys` into `store`, one `systemd-creds encrypt` per key.
///
/// Values travel on stdin — never argv, never a temporary file.
fn seal_all(keys: &[String], store: &Path) -> Result<()> {
    for key in keys {
        if !is_valid_var_name(key) {
            bail!("cred-env credstore-install: invalid credential key `{key}`");
        }
        // `env::var` (not `var_os`): `@secrets` values are UTF-8 by
        // construction, and a missing key must fail loudly here.
        let value = env::var(key).map_err(|_| {
            eyre!("cred-env credstore-install: credential `{key}` is not set in the environment")
        })?;
        if value.is_empty() {
            bail!("cred-env credstore-install: credential `{key}` is empty");
        }
        let store_arg = store.to_string_lossy().into_owned();
        let path = format!("{store_arg}/{key}");
        let mut command = Command::new("sudo");
        no_prompt(&mut command);
        let mut child = command
            .args(["systemd-creds", "encrypt", "--with-key=host", "--name", key, "-", &path])
            .stdin(Stdio::piped())
            .spawn()
            .wrap_err("cred-env credstore-install: cannot run `sudo systemd-creds encrypt`")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(value.as_bytes())
                .wrap_err("cred-env: cannot write to systemd-creds stdin")?;
        }
        let status = child.wait().wrap_err("cred-env: systemd-creds did not finish")?;
        if !status.success() {
            bail!("cred-env credstore-install: systemd-creds failed for `{key}` (status {status})");
        }
        sudo(&["chmod", "0600", &path])?;
        crate::ui::report!("==> credential written: {key}");
    }
    Ok(())
}

/// Keep `sudo` from prompting when the caller has no terminal to answer on.
///
/// A playbook step, a unit's `ExecStartPre=`, and a piped bundle all run with
/// a non-TTY stdin: a prompt there either hangs or consumes the pipe. An
/// interactive operator keeps the prompt, so `credstore-install` still works
/// on a host whose sudo is password-protected.
fn no_prompt(cmd: &mut Command) {
    if !std::io::stdin().is_terminal() {
        cmd.arg("-n");
    }
}

/// Run a command under `sudo` (the deploy user has NOPASSWD sudo).
fn sudo(args: &[&str]) -> Result<()> {
    let mut cmd = Command::new("sudo");
    no_prompt(&mut cmd);
    let status = cmd
        .args(args)
        .status()
        .wrap_err_with(|| format!("cred-env: cannot run `sudo {}`", args.first().unwrap_or(&"")))?;
    if !status.success() {
        bail!("cred-env: `sudo {}` failed (status {status})", args.first().unwrap_or(&""));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        HOST_KEY_PATH, fs, is_valid_service_name, is_valid_var_name, record_fingerprint,
        record_manifest, seal_fingerprint, store_is_current,
    };

    #[test]
    fn host_key_path_is_the_systemd_default() {
        assert_eq!(HOST_KEY_PATH, "/var/lib/systemd/credential.secret");
    }

    #[test]
    fn fingerprint_changes_when_the_host_key_rotates() {
        let keys = vec!["SHELLFLOW_FP_KEY_A".to_owned(), "SHELLFLOW_FP_KEY_B".to_owned()];
        let before = seal_fingerprint(&keys, b"host-key-a").unwrap();
        let after = seal_fingerprint(&keys, b"host-key-b").unwrap();
        assert_ne!(before, after, "a rotated host key must force a re-seal");
        assert_eq!(before, seal_fingerprint(&keys, b"host-key-a").unwrap());
    }

    #[test]
    fn a_swapped_back_ciphertext_is_not_a_cache_hit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = dir.path().join("svc");
        fs::create_dir_all(&store).expect("store");
        fs::write(store.join("KEY"), b"sealed-v2").expect("seal");
        let keys = vec!["KEY".to_string()];
        record_fingerprint(&store, "fingerprint");
        record_manifest(&store, &keys);
        assert!(store_is_current(&store, &keys, "fingerprint"));
        fs::write(store.join("KEY"), b"sealed-v1").expect("old ciphertext");
        assert!(
            !store_is_current(&store, &keys, "fingerprint"),
            "a restored old ciphertext must force a re-seal"
        );
    }

    #[test]
    fn var_name_validation_matches_the_env_parser() {
        assert!(is_valid_var_name("A"));
        assert!(is_valid_var_name("_private"));
        assert!(is_valid_var_name("Z9_Key"));
        assert!(!is_valid_var_name(""));
        assert!(!is_valid_var_name("1BAD"));
        assert!(!is_valid_var_name("BAD-NAME"));
        assert!(!is_valid_var_name("BAD NAME"));
        assert!(!is_valid_var_name("BAD.NAME"));
    }

    #[test]
    fn service_name_validation_rejects_unsafe_names() {
        assert!(is_valid_service_name("myapp"));
        assert!(is_valid_service_name("a"));
        assert!(is_valid_service_name("secret-app"));
        assert!(is_valid_service_name("zenoh2"));
        assert!(!is_valid_service_name(""));
        assert!(!is_valid_service_name("."));
        assert!(!is_valid_service_name(".."));
        assert!(!is_valid_service_name("../evil"));
        assert!(!is_valid_service_name("a/b"));
        assert!(!is_valid_service_name("-lead"));
        assert!(!is_valid_service_name("UPPER"));
        assert!(!is_valid_service_name("a b"));
        assert!(!is_valid_service_name("a--b"));
    }
}
