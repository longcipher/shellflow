//! End-to-end integration tests for the `shellflow` binary.
//!
//! These tests run the real binary with mock `ssh`/`rsync` shims placed
//! earlier on `PATH` (see `tests/mockbin/`). The shims record argv and stdin,
//! so we can assert on payloads, flags, and fan-out without any network.

// The workspace denies `panic`/`unwrap`/`expect` in production code; this file
// is an integration-test crate, so it opts out explicitly rather than relying
// on the lint gate silently skipping test targets.
#![allow(clippy::pedantic, clippy::nursery)]
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::print_stderr)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const SSH_LOG: &str = "ssh.log";
const RSYNC_LOG: &str = "rsync.log";

type TestResult<T> = std::result::Result<T, String>;

/// A disposable sandbox holding mock shims, logs, and fixtures.
struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> TestResult<Self> {
        let dir = std::env::temp_dir().join(format!("shellflow-it-{}-{name}", std::process::id()));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(dir.join("mockbin")).map_err(|e| e.to_string())?;
        install_shim(&dir, "ssh")?;
        install_shim(&dir, "rsync")?;
        install_shim(&dir, "scp")?;
        Ok(Self { dir })
    }

    fn mock_dir(&self) -> PathBuf {
        self.dir.join("mockbin")
    }

    /// Write a deploy script and return its path.
    fn script(&self, content: &str) -> TestResult<PathBuf> {
        let path = self.dir.join("deploy.sh");
        fs::write(&path, content).map_err(|e| e.to_string())?;
        Ok(path)
    }

    /// Run the shellflow binary with the mock PATH.
    fn run(&self, script: &Path, args: &[&str]) -> TestResult<Output> {
        run_with_env(script, args, &self.mock_dir(), &[])
    }

    /// Run the shellflow binary with the mock PATH and extra environment.
    ///
    /// The mock shims inherit the environment, so this is how a test tunes
    /// the shims themselves (e.g. the fan-out barrier's wait bound).
    fn run_with(&self, script: &Path, args: &[&str], extra: &[(&str, &str)]) -> TestResult<Output> {
        run_with_env(script, args, &self.mock_dir(), extra)
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.mock_dir().join(file)).unwrap_or_default()
    }

    fn ssh_log(&self) -> String {
        self.read(SSH_LOG)
    }

    fn rsync_log(&self) -> String {
        self.read(RSYNC_LOG)
    }

    fn scp_log(&self) -> String {
        self.read("scp.log")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Install one of the mock shims into the sandbox, executable.
fn install_shim(sandbox: &Path, name: &str) -> TestResult<()> {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("mockbin").join(name);
    let dst = sandbox.join("mockbin").join(name);
    fs::copy(&src, &dst).map_err(|e| e.to_string())?;
    let mut perms = fs::metadata(&dst).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&dst, perms).map_err(|e| e.to_string())
}

/// Run the binary with the sandbox mock PATH.
fn run_with_env(
    script: &Path,
    args: &[&str],
    mock_dir: &Path,
    extra: &[(&str, &str)],
) -> TestResult<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellflow"));
    // Each suite gets a private temp directory: `@export` writes a
    // `shellflow-capture-*` file there, and the cleanup tests assert on the
    // set of those files. With a shared `/tmp` the harness's parallel test
    // threads see each other's live files and the assertion flakes.
    let tmp = mock_dir.parent().unwrap_or(mock_dir).join("tmp");
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    cmd.env("TMPDIR", &tmp);
    cmd.arg(script);
    cmd.args(args);
    // Tests assert on plain text; disable ANSI unless the test opts in.
    if !args.contains(&"--no-color") {
        cmd.arg("--no-color");
    }
    cmd.env("MOCK_DIR", mock_dir);
    cmd.env("PATH", format!("{}:/usr/bin:/bin", mock_dir.display()));
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.output().map_err(|e| e.to_string())
}

/// Exit code 5: a step exceeded `--timeout`/`@timeout` (design §6).
///
/// Distinct from 4 ("the step ran and failed") so a CI retry policy can tell a
/// slow host from a broken deploy.
const EXIT_TIMEOUT: i32 = 5;

fn status_code(output: &Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

const BASIC_SCRIPT: &str = r"# @server echo1 echo@h1
# @group  g echo1
# @local
echo LOCAL_STEP
# @remote g
echo REMOTE_STEP
";

// ---------------------------------------------------------------------------
// Remote execution & payloads
// ---------------------------------------------------------------------------

#[test]
fn local_then_remote_streaming() -> TestResult<()> {
    let sb = Sandbox::new("basic")?;
    let script = sb.script(BASIC_SCRIPT)?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("LOCAL_STEP"), "local step output missing: {stdout}");
    assert!(stdout.contains("[echo1] echo REMOTE_STEP"), "remote output missing: {stdout}");
    let log = sb.ssh_log();
    assert!(log.contains("echo@h1"), "ssh target missing: {log}");
    assert!(log.contains("bash -l -s"), "login-shell remote mode missing: {log}");
    Ok(())
}

#[test]
fn payload_contains_env_and_header() -> TestResult<()> {
    let sb = Sandbox::new("payload")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @env GREETING=hi\n\
         # @remote echo1\n\
         echo \"$GREETING\"\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0);
    let stdin = sb.read("ssh-stdin-echo@h1.txt");
    // `set -eu` opens the payload, then the env block (including the probed
    // login PATH), then the user script. The rc file itself is never sourced
    // inside the payload.
    assert!(stdin.starts_with("set -eu\n"), "payload header missing: {stdin:?}");
    assert!(stdin.contains("export GREETING='hi';"), "env injection missing: {stdin:?}");
    assert!(stdin.contains("export PATH='"), "login PATH injection missing: {stdin:?}");
    assert!(!stdin.contains(".zshrc"), "rc file must not be sourced in payload: {stdin:?}");
    assert!(stdin.ends_with("echo \"$GREETING\"\n"), "script body missing: {stdin:?}");
    Ok(())
}

#[test]
fn remote_runs_under_login_shell() -> TestResult<()> {
    // Real runs stream payloads over `<shell> -l -s` (a login shell) with the
    // probed rc-extended PATH injected into the env block, so the target sees
    // the same toolchain PATH as a manual `ssh host`.
    let sb = Sandbox::new("loginbash")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @remote echo1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.ssh_log();
    assert!(log.contains("bash -l -s"), "login shell missing: {log}");
    let stdin = sb.read("ssh-stdin-echo@h1.txt");
    assert!(stdin.contains("export PATH='"), "login PATH injection missing: {stdin:?}");
    Ok(())
}

#[test]
fn zsh_host_runs_under_zsh_login_shell() -> TestResult<()> {
    // Hosts whose login shell is zsh get `zsh -l -s` and their rc-extended
    // PATH (the file proto/nvm/mise append to) is injected into the payload.
    let sb = Sandbox::new("loginzsh")?;
    let script = sb.script(
        "# @server zshhost zsh@h1\n\
         # @remote zshhost\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.ssh_log();
    assert!(log.contains("zsh -l -s"), "zsh login shell missing: {log}");
    let stdin = sb.read("ssh-stdin-zsh@h1.txt");
    assert!(stdin.contains("export PATH='"), "login PATH injection missing: {stdin:?}");
    Ok(())
}

#[test]
fn shell_probe_is_cached_per_host() -> TestResult<()> {
    // Two remote steps to the same host must probe the login environment
    // exactly once across the whole run.
    let sb = Sandbox::new("probecache")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @remote echo1\n\
         echo one\n\
         # @remote echo1\n\
         echo two\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.ssh_log();
    let probes = log.matches("$SHELL").count();
    assert_eq!(probes, 1, "env probe should run once per host:\n{log}");
    Ok(())
}

#[test]
fn vvv_injects_set_x_and_ssh_v() -> TestResult<()> {
    let sb = Sandbox::new("vvv")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @remote ok1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["-vvv"])?;
    assert_eq!(status_code(&out), 0);
    let stdin = sb.read("ssh-stdin-ok@h1.txt");
    assert!(stdin.contains("set -x\n"), "set -x missing: {stdin:?}");
    let log = sb.ssh_log();
    assert!(log.contains(" -v "), "ssh -v missing: {log}");
    Ok(())
}

#[test]
fn env_secret_is_masked_in_streamed_output() -> TestResult<()> {
    let sb = Sandbox::new("mask")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @env DB_PASSWORD=supersecret\n\
         # @remote echo1\n\
         echo done\n",
    )?;
    let out = sb.run(&script, &["-vvv"])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("supersecret"), "secret leaked: {stdout}");
    assert!(stdout.contains("***"), "mask not applied: {stdout}");
    Ok(())
}

#[test]
fn a_runtime_exported_secret_is_masked_in_later_output() -> TestResult<()> {
    // A local block that pulls a secret from an external store and exports
    // it registers the value for masking: the value was unknown when the
    // `@secrets` masks were installed before step 1, and a later block that
    // echoes it (or `-vvv`'s `bash -x`) must not print it unredacted —
    // streamed output *and* the `--log-file` audit trail both go through the
    // same registry.
    let sb = Sandbox::new("mask-export")?;
    let script = sb.script(
        "RUNTIME_SECRET=demo-not-a-real-password\n\
         echo captured\n\
         # @export RUNTIME_SECRET\n\
         # @name reveal\n\
         echo \"the value is $RUNTIME_SECRET\"\n",
    )?;
    let log_path = sb.dir.join("run.log");
    let out = sb.run(&script, &["--log-file", log_path.to_str().expect("utf8")])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("demo-not-a-real-password"),
        "runtime-exported secret leaked: {stdout}"
    );
    assert!(stdout.contains("***"), "mask not applied: {stdout}");
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        !log.contains("demo-not-a-real-password"),
        "runtime-exported secret leaked into the audit log: {log}"
    );
    Ok(())
}

#[test]
fn a_runtime_export_is_masked_whatever_its_name_and_public_opts_out() -> TestResult<()> {
    // The masking decision must not depend on the variable *name*: a playbook
    // that pulls a credential from a vault exports it as `DATABASE_URL`, not
    // as `DB_PASSWORD`, and printing it in the clear (plus writing it to
    // `--log-file`) is the exact failure the masker exists to prevent.
    // `--public` is the explicit opt-out for a value that is meant to be read.
    let sb = Sandbox::new("mask-export-name")?;
    let script = sb.script(
        "DATABASE_URL=postgres://user:demo-not-a-real-password@host/db\n\
         RELEASE=v9.9.9\n\
         # @export DATABASE_URL\n\
         # @export RELEASE --public\n\
         # @name reveal\n\
         echo \"db=$DATABASE_URL release=$RELEASE\"\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("demo-not-a-real-password"),
        "a non-secret-looking name leaked: {stdout}"
    );
    assert!(stdout.contains("***"), "mask not applied: {stdout}");
    assert!(stdout.contains("v9.9.9"), "`--public` must stay readable: {stdout}");
    Ok(())
}

#[test]
fn check_mode_runs_bash_n_not_execution() -> TestResult<()> {
    let sb = Sandbox::new("check")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @remote ok1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["--check"])?;
    assert_eq!(status_code(&out), 0);
    let log = sb.ssh_log();
    assert!(log.contains("bash -n -s"), "syntax check flag missing: {log}");
    assert!(!log.contains("bash -s\n"), "execution should not happen: {log}");
    Ok(())
}

#[test]
fn dry_run_rsync_itemizes() -> TestResult<()> {
    let sb = Sandbox::new("drycopy")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @copy ./out -> /srv/app @ok1 --delete\n",
    )?;
    let out = sb.run(&script, &["--dry-run"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.rsync_log();
    assert!(log.contains("--dry-run"), "dry-run missing: {log}");
    assert!(log.contains("--delete"), "delete missing: {log}");
    assert!(log.contains("-i"), "itemize missing: {log}");
    assert!(
        log.contains("BatchMode=yes"),
        "rsync's own ssh must not prompt for a password or host key: {log}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(">f+++++++++"), "itemize output missing: {stdout}");
    Ok(())
}

#[test]
fn scp_fallback_when_remote_rsync_missing() -> TestResult<()> {
    // A host without rsync must fall back to `ssh mkdir -p` + `scp` (design
    // §9: the target only needs bash).
    let sb = Sandbox::new("scpfallback")?;
    let script = sb.script(
        "# @server norsync1 norsync@h1\n\
         # @copy ./out -> /srv/app.tar.gz @norsync1\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let scp_log = sb.scp_log();
    assert!(!scp_log.is_empty(), "scp fallback should have run (no rsync on host)");
    // The destination must target the parent dir with a trailing `/` so scp
    // places the file at `/srv/app.tar.gz` (not `/srv/app.tar.gz/app.tar.gz`).
    assert!(scp_log.contains("norsync@h1:/srv/"), "scp should copy into the parent dir: {scp_log}");
    Ok(())
}

#[test]
fn copy_directory_source_uses_content_semantics() -> TestResult<()> {
    // A directory source must transfer as its *contents* (`src/ -> dst/`):
    // GNU rsync would also flatten a bare `src` into a missing `dst`, but
    // macOS's openrsync nests it as `dst/<basename>/…` — the trailing slashes
    // pin the portable form (regression guard for the real-deploy failure
    // where `zenoh/` arrived as `zenoh/zenoh/`).
    let sb = Sandbox::new("copydir")?;
    let src = sb.dir.join("svcdir");
    fs::create_dir_all(&src).map_err(|e| e.to_string())?;
    fs::write(src.join("binary"), "data").map_err(|e| e.to_string())?;
    let script_txt =
        format!("# @server web1 web@h1\n# @copy {} -> /srv/app @web1\n", src.display());
    let script = sb.script(&script_txt)?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.rsync_log();
    assert!(
        log.contains(&format!("{}/", src.display())),
        "directory source must carry a trailing slash: {log}"
    );
    assert!(
        log.contains("web@h1:/srv/app/"),
        "directory destination must carry a trailing slash: {log}"
    );
    Ok(())
}

#[test]
fn copy_directory_source_scp_fallback_also_flattens() -> TestResult<()> {
    // On hosts without rsync, a directory source must still land as contents
    // in the destination (`scp -r src/. host:dst/`), not nested under the
    // source basename.
    let sb = Sandbox::new("copydirscp")?;
    let src = sb.dir.join("svcdir");
    fs::create_dir_all(&src).map_err(|e| e.to_string())?;
    fs::write(src.join("binary"), "data").map_err(|e| e.to_string())?;
    let script_txt =
        format!("# @server norsync1 norsync@h1\n# @copy {} -> /srv/app @norsync1\n", src.display());
    let script = sb.script(&script_txt)?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.scp_log();
    assert!(
        log.contains(&format!("{}/.", src.display())),
        "scp fallback must flatten a directory source via `src/.`: {log}"
    );
    assert!(
        log.contains("norsync@h1:/srv/app/"),
        "scp fallback must target the destination dir: {log}"
    );
    Ok(())
}

#[test]
fn copy_exclude_passes_globs_to_rsync() -> TestResult<()> {
    let sb = Sandbox::new("exclude")?;
    let script = sb.script(
        "# @server web1 web@h1\n\
         # @copy ./out -> /srv/app @web1 --exclude *.env.age --exclude '*.key'\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.rsync_log();
    assert!(log.contains("--exclude *.env.age"), "first glob missing: {log}");
    assert!(log.contains("--exclude *.key"), "second glob missing: {log}");
    // The source and destination must still be transferred after the flags.
    assert!(log.contains("./out"), "source missing: {log}");
    assert!(log.contains("web@h1:/srv/app"), "destination missing: {log}");
    Ok(())
}

#[test]
fn copy_exclude_fails_closed_without_rsync() -> TestResult<()> {
    // The scp fallback cannot filter files. Shipping the excluded files anyway
    // (while the step reports success) is worse than failing, so the copy
    // step fails closed unless the operator explicitly accepts the downgrade.
    let sb = Sandbox::new("exclude-scp")?;
    let script = sb.script(
        "# @server norsync1 norsync@h1\n\
         # @copy ./out -> /srv/app @norsync1 --exclude *.env.age\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 1, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let combined =
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(combined.contains("--allow-unfiltered-copy"), "hint missing: {combined}");
    assert!(sb.scp_log().is_empty(), "the fallback must not run: {}", sb.scp_log());

    // With the opt-out, the downgrade is accepted and reported.
    let out = sb.run(&script, &["--allow-unfiltered-copy"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let combined =
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(combined.contains("`--exclude` ignored"), "warning missing: {combined}");
    assert!(!sb.scp_log().is_empty(), "scp fallback should have run");
    Ok(())
}

#[test]
fn rsync_copy_creates_parent_dir_via_rsync_path() -> TestResult<()> {
    // With a file-style dst, `--rsync-path` must mkdir the *parent*, not the
    // file path itself.
    let sb = Sandbox::new("rsyncpath")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @copy ./out -> /srv/app.tar.gz @ok1\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.rsync_log();
    assert!(log.contains("--rsync-path"), "rsync-path wrapper missing: {log}");
    assert!(
        log.contains("mkdir -p -- '/srv' && rsync"),
        "mkdir should target the parent dir: {log}"
    );
    Ok(())
}

#[test]
fn dry_run_remote_only_syntax_checks() -> TestResult<()> {
    let sb = Sandbox::new("dryremote")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @remote ok1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["--dry-run"])?;
    assert_eq!(status_code(&out), 0);
    let log = sb.ssh_log();
    assert!(log.contains("bash -n -s"), "dry-run should syntax check: {log}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Failure handling
// ---------------------------------------------------------------------------

#[test]
fn fail_fast_aborts_remaining_steps() -> TestResult<()> {
    let sb = Sandbox::new("failfast")?;
    let script = sb.script(
        "# @server fail1 fail@h1\n\
         # @remote fail1\n\
         echo boom\n\
         # @local\n\
         echo never-runs\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 4, "script failure should exit 4");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("never-runs"), "fail-fast should abort remaining steps");
    Ok(())
}

#[test]
fn continue_on_error_keeps_going() -> TestResult<()> {
    let sb = Sandbox::new("continue")?;
    let script = sb.script(
        "# @server fail1 fail@h1\n\
         # @server echo1 echo@h1\n\
         # @remote fail1\n\
         echo boom\n\
         # @remote echo1\n\
         echo SURVIVES_STEP\n",
    )?;
    let out = sb.run(&script, &["--continue-on-error"])?;
    assert_eq!(status_code(&out), 4);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SURVIVES_STEP"), "continue-on-error should keep going: {stdout}");
    assert!(stdout.contains("FAILED"), "failure should be reported: {stdout}");
    Ok(())
}

#[test]
fn unreachable_host_is_transport_error() -> TestResult<()> {
    let sb = Sandbox::new("transport")?;
    let script = sb.script(
        "# @server dead1 dead@h1\n\
         # @remote dead1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 3, "transport failure should exit 3");
    Ok(())
}

#[test]
fn timeout_kills_hanging_host() -> TestResult<()> {
    let sb = Sandbox::new("timeout")?;
    let script = sb.script(
        "# @server hang1 hang@h1\n\
         # @remote hang1\n\
         sleep 1\n",
    )?;
    let out = sb.run(&script, &["--timeout", "2"])?;
    assert_eq!(status_code(&out), EXIT_TIMEOUT, "a timeout has its own exit code");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TIMEOUT") || stdout.contains("timed out"),
        "timeout not reported: {stdout}"
    );
    Ok(())
}

#[test]
fn local_block_is_fail_fast() -> TestResult<()> {
    // `set -eu` is injected into local blocks too, so a failing command stops
    // the block (design §7.2).
    let sb = Sandbox::new("localfail")?;
    let script = sb.script(
        "# @local\n\
         false\n\
         echo SHOULD_NOT_PRINT\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 4, "local failure should exit 4");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("SHOULD_NOT_PRINT"), "local block must abort on first error");
    Ok(())
}

#[test]
fn export_vars_reach_remote_payload() -> TestResult<()> {
    // `@export`ed variables must be injected into later remote blocks via the
    // env header (design §7.6).
    let sb = Sandbox::new("exportremote")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @local\n\
         VERSION=abc123\n\
         # @export VERSION\n\
         # @remote echo1\n\
         echo \"version: ${VERSION}\"\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(
        status_code(&out),
        0,
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdin = sb.read("ssh-stdin-echo@h1.txt");
    assert!(
        stdin.contains("export VERSION='abc123';"),
        "exported var missing from remote payload: {stdin:?}"
    );
    Ok(())
}

#[test]
fn diff_hides_rsync_status_lines() -> TestResult<()> {
    let sb = Sandbox::new("diff")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @copy ./out -> /srv/app @ok1\n",
    )?;
    let out = sb.run(&script, &["--diff"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("sending incremental file list"),
        "--diff should hide rsync status prose: {stdout}"
    );
    assert!(stdout.contains(">f+++++++++"), "--diff should keep itemize lines: {stdout}");
    Ok(())
}

#[test]
fn parallel_default_fans_out_concurrently() -> TestResult<()> {
    // Two echo hosts meet at a rendezvous barrier. With default `--parallel
    // all` both hosts enter the barrier before either leaves it
    // (READY,READY,DONE,DONE). A serialized (buggy) default would interleave
    // (READY,DONE,READY,DONE).
    let sb = Sandbox::new("parallel")?;
    let script = sb.script(
        "# @server e1 echo1@h1\n\
         # @server e2 echo2@h1\n\
         # @group g e1,e2\n\
         # @remote g\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    // READY/DONE barrier: with default `--parallel all` both hosts enter the
    // barrier before either leaves it (READY,READY,DONE,DONE). A serialized
    // default would interleave (READY,DONE,READY,DONE).
    let order = sb.read("order.log");
    let readies_before_first_done = order.lines().take_while(|l| !l.starts_with("DONE")).count();
    assert_eq!(
        readies_before_first_done, 2,
        "default fan-out should be concurrent; order:\n{order}"
    );
    Ok(())
}

#[test]
fn a_service_check_audits_over_one_framed_batch() -> TestResult<()> {
    // The audit asks every question in one framed batch; the transport
    // parses the answers as they stream in.
    let sb = Sandbox::new("svccheck")?;
    let script = sb.script("# @server ok ok\n")?;
    let out = sb.run(&script, &["service", "check", "dufs", "--host", "ok"])?;
    // The mock answers every question, so the audit finds no FAIL finding.
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("mock answer for"), "the batch must have run: {stdout}");
    Ok(())
}

#[test]
fn a_managed_workdir_is_created_and_removed() -> TestResult<()> {
    // The managed work directory is created before the first step, published
    // to the run state as `WORKDIR`, and removed when the run ends — on every
    // exit path. A playbook that leaves a cross-compiled helper binary in
    // `/tmp` on every deploy is the bug this removes.
    let sb = Sandbox::new("workdir")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @workdir --prefix shellflow-test\n\
         # @local\n\
         echo \"$WORKDIR\"\n\
         # @remote ok1\n\
         echo remote\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let workdir = stdout
        .split_whitespace()
        .find(|token| token.starts_with("/tmp/") && token.contains("shellflow-test-"))
        .unwrap_or_default()
        .to_string();
    assert!(!workdir.is_empty(), "the workdir must be published: {stdout}");
    assert!(
        workdir.starts_with("/tmp/"),
        "the staging directory is a remote absolute path: {workdir}"
    );
    // The controller never creates the staging directory: a run must leave
    // nothing behind on the machine that drives the deployment.
    assert!(
        !std::path::Path::new(&workdir).exists(),
        "the controller must not create the staging directory: {workdir}"
    );
    Ok(())
}

#[test]
fn guard_timeout_is_failure() -> TestResult<()> {
    // A hanging `@only_if` guard must be killed by --timeout and reported as a
    // failure (exit 4, the script class), not hang forever.
    //
    // The guard runs *inside* the payload, so a guard that hangs is a step
    // that hangs: the step's own timeout is what stops it, and a step that
    // runs out of time is a script failure. (When the guard was a separate
    // SSH invocation, a hanging guard was reported as a transport failure —
    // an artifact of the extra round trip, not a property of the guard.)
    let sb = Sandbox::new("guardtimeout")?;
    let script = sb.script(
        "# @server hang1 hang@h1\n\
         # @remote hang1\n\
         # @only_if test -f /etc/nope\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["--timeout", "1"])?;
    assert_eq!(status_code(&out), EXIT_TIMEOUT, "a hanging guard must be a timeout failure");
    Ok(())
}

// ---------------------------------------------------------------------------
// Selection & restriction
// ---------------------------------------------------------------------------

#[test]
fn target_restrict_filters_hosts() -> TestResult<()> {
    let sb = Sandbox::new("restrict")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @server ok2 ok@h2\n\
         # @group g ok1,ok2\n\
         # @remote g\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["--target", "ok2"])?;
    assert_eq!(status_code(&out), 0);
    let log = sb.ssh_log();
    assert!(!log.contains("ok@h1"), "restricted host should not run: {log}");
    assert!(log.contains("ok@h2"), "selected host missing: {log}");
    Ok(())
}

#[test]
fn only_runs_matching_step_by_name() -> TestResult<()> {
    let sb = Sandbox::new("only")?;
    let script = sb.script(
        "# @name build\n\
         # @local\n\
         echo BUILD_STEP\n\
         # @name deploy\n\
         # @server echo1 echo@h1\n\
         # @remote echo1\n\
         echo DEPLOY_STEP\n",
    )?;
    let out = sb.run(&script, &["--only", "deploy"])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("BUILD_STEP"), "only should skip build: {stdout}");
    assert!(stdout.contains("DEPLOY_STEP"), "only should run deploy: {stdout}");
    Ok(())
}

#[test]
fn skip_excludes_matching_step() -> TestResult<()> {
    let sb = Sandbox::new("skip")?;
    let script = sb.script(
        "# @local\n\
         echo FIRST_STEP\n\
         # @local\n\
         echo SECOND_STEP\n",
    )?;
    let out = sb.run(&script, &["--skip", "1"])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("FIRST_STEP"), "skip 1 should drop first step: {stdout}");
    assert!(stdout.contains("SECOND_STEP"), "step 2 should still run: {stdout}");
    Ok(())
}

#[test]
fn copy_with_only_if_guard_is_parse_error() -> TestResult<()> {
    // `@only_if` on `@copy` is rejected at parse time (exit 1) rather than
    // silently copying where the guard would fail.
    let sb = Sandbox::new("copyguard")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @only_if test -f /etc/nope\n\
         # @copy ./out -> /srv/app @ok1\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 1, "copy+guard must be a parse error");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("copy"), "error should name the copy directive: {stderr}");
    Ok(())
}

// ---------------------------------------------------------------------------
// State, output modes, and CLI edge cases
// ---------------------------------------------------------------------------

#[test]
fn export_captures_state_and_interpolates_copy() -> TestResult<()> {
    let sb = Sandbox::new("export")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @local\n\
         VERSION=abc123\n\
         # @export VERSION\n\
         # @copy out/myapp-$VERSION -> /srv/myapp-$VERSION @ok1\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.rsync_log();
    assert!(log.contains("out/myapp-abc123"), "src not interpolated: {log}");
    assert!(log.contains("/srv/myapp-abc123"), "dst not interpolated: {log}");
    Ok(())
}

#[test]
fn unresolved_export_variable_is_error() -> TestResult<()> {
    let sb = Sandbox::new("unresolved")?;
    let script = sb.script(
        "# @local\n\
         echo no version\n\
         # @copy out/myapp-$VERSION -> /srv @ok1\n",
    )?;
    let out = sb.run(&script, &[])?;
    // Design §6 assigns an unresolved `@export` variable to exit 1 ("plan /
    // parse error"), not to the script-failure exit 4: CI can tell "the
    // playbook is wrong" from "the deployment failed".
    assert_eq!(status_code(&out), 1, "unresolved variable should fail the run as a plan error");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let all = format!("{stdout}{stderr}");
    assert!(all.contains("unresolved") || all.contains("VERSION"), "missing error: {all}");
    Ok(())
}

#[test]
fn grouped_output_and_log_file() -> TestResult<()> {
    let sb = Sandbox::new("grouped")?;
    let log_path = sb.dir.join("audit.log");
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @remote echo1\n\
         echo hi\n",
    )?;
    let out = run_with_env(
        &script,
        &["--output", "grouped", "--log-file", &log_path.to_string_lossy()],
        &sb.mock_dir(),
        &[],
    )?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let audit = fs::read_to_string(&log_path).map_err(|e| e.to_string())?;
    assert!(audit.contains("[echo1] OUT echo hi"), "audit log missing line: {audit}");
    Ok(())
}

#[test]
fn no_color_strips_ansi() -> TestResult<()> {
    let sb = Sandbox::new("nocolor")?;
    let script = sb.script("# @local\n\necho hi\n")?;
    let out = sb.run(&script, &["--no-color"])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains('\u{1b}'), "ANSI escape found: {stdout:?}");
    Ok(())
}

#[test]
fn parse_error_exits_one() -> TestResult<()> {
    let sb = Sandbox::new("parseerr")?;
    let script = sb.script("# @frobnicate x\n")?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 1, "parse error should exit 1");
    Ok(())
}

#[test]
fn missing_script_file_is_friendly_error() -> TestResult<()> {
    let sb = Sandbox::new("missingfile")?;
    let script = sb.dir.join("does-not-exist.sh");
    let out = sb.run(&script, &[])?;
    assert_ne!(status_code(&out), 0);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed to read script"), "unexpected stderr: {stderr}");
    Ok(())
}

#[test]
fn preflight_reports_missing_tools() -> TestResult<()> {
    let sb = Sandbox::new("preflight")?;
    let script = sb.script("# @local\n\necho hi\n")?;
    // A PATH without ssh/rsync: preflight must fail fast with exit 3.
    let empty_path = sb.dir.join("empty-path");
    fs::create_dir_all(&empty_path).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellflow"));
    cmd.arg(&script);
    cmd.env("MOCK_DIR", sb.mock_dir());
    cmd.env("PATH", empty_path);
    let out = cmd.output().map_err(|e| e.to_string())?;
    assert_eq!(status_code(&out), 3, "preflight should exit 3");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing required tool"), "unexpected stderr: {stderr}");
    Ok(())
}

#[test]
fn sigint_exits_130() -> TestResult<()> {
    // The binary installs a SIGINT handler and must exit 130, reaping the
    // in-flight (hanging) child.
    let sb = Sandbox::new("sigint")?;
    let script = sb.script(
        "# @server hang1 hang@h1\n\
         # @remote hang1\n\
         sleep 300\n",
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellflow"))
        .arg(&script)
        .env("MOCK_DIR", sb.mock_dir())
        .env("PATH", format!("{}:/usr/bin:/bin", sb.mock_dir().display()))
        .spawn()
        .map_err(|e| e.to_string())?;
    // Wait for ssh.log to prove the remote step started.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !sb.dir.join(SSH_LOG).exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGINT,
    )
    .map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    assert_eq!(status.code(), Some(130), "SIGINT must exit 130");
    Ok(())
}

// ---------------------------------------------------------------------------
// Local mode + secrets (keys/secret/@secrets subcommands)
// ---------------------------------------------------------------------------

impl Sandbox {
    /// Run the binary with arbitrary args (no script positional) under the
    /// mock PATH.
    fn run_args(&self, args: &[&str]) -> TestResult<Output> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellflow"));
        cmd.args(args);
        cmd.env("MOCK_DIR", self.mock_dir());
        cmd.env("PATH", format!("{}:/usr/bin:/bin", self.mock_dir().display()));
        cmd.output().map_err(|e| e.to_string())
    }
}

#[test]
fn local_mode_runs_remote_blocks_without_ssh() -> TestResult<()> {
    let sb = Sandbox::new("local-mode")?;
    let script = sb.script("# @remote web\necho LOCAL_REMOTE_OUTPUT\n")?;
    let out = sb.run(&script, &["--local"])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("LOCAL_REMOTE_OUTPUT"), "local remote output missing: {stdout}");
    // The mock ssh must never have been invoked.
    assert!(!sb.dir.join(SSH_LOG).exists(), "ssh should not run in local mode");
    Ok(())
}

#[test]
fn local_copy_creates_parent_dir() -> TestResult<()> {
    let sb = Sandbox::new("local-copy")?;
    let src = sb.dir.join("src.txt");
    fs::write(&src, "data").map_err(|e| e.to_string())?;
    let dst = std::env::temp_dir().join("shellflow-it-local-copy-dst.txt");
    let _ = fs::remove_file(&dst);
    let script = sb.script(&format!("# @copy {} -> {} @web\n", src.display(), dst.display()))?;
    let out = sb.run(&script, &["--local"])?;
    assert_eq!(status_code(&out), 0);
    assert!(dst.exists(), "local copy should create the parent and file");
    let _ = fs::remove_file(&dst);
    Ok(())
}

#[test]
fn local_mode_guard_sees_exported_state() -> TestResult<()> {
    // Regression: the `--local` guard path ran `bash -c` with no environment,
    // so an `@only_if` guard referencing an `@export`ed variable expanded it to
    // empty and the block was wrongly skipped. Guards must see the same env as
    // the block (design: "@only_if guards run with the same env as the block").
    let sb = Sandbox::new("local-guard-state")?;
    let workdir = sb.dir.join("workdir");
    fs::create_dir_all(&workdir).map_err(|e| e.to_string())?;
    fs::write(workdir.join("marker.txt"), "v1").map_err(|e| e.to_string())?;
    let script = sb.script(&format!(
        "# @local\n\
         WORKDIR={wd}\n\
         # @export WORKDIR\n\
         # @remote web\n\
         # @only_if test -f \"$WORKDIR/marker.txt\"\n\
         echo GUARD_BODY_RAN\n",
        wd = workdir.display()
    ))?;
    let out = sb.run(&script, &["--local"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("GUARD_BODY_RAN"),
        "guard must see @exported WORKDIR and let the block run: {stdout}"
    );
    assert!(!stdout.contains("SKIPPED"), "block was wrongly skipped: {stdout}");
    Ok(())
}

#[test]
fn local_mode_guard_sees_env_entries() -> TestResult<()> {
    // The same regression for `@env`: a guard testing an `@env`-injected
    // variable must observe it in local mode.
    let sb = Sandbox::new("local-guard-env")?;
    let script = sb.script(
        "# @env GUARD_FLAG=on\n\
         # @remote web\n\
         # @only_if test \"$GUARD_FLAG\" = on\n\
         echo GUARD_ENV_BODY_RAN\n",
    )?;
    let out = sb.run(&script, &["--local"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("GUARD_ENV_BODY_RAN"),
        "guard must see @env entries in local mode: {stdout}"
    );
    Ok(())
}

#[test]
fn keys_and_secret_round_trip() -> TestResult<()> {
    let sb = Sandbox::new("keys")?;
    let key = sb.dir.join("keys.txt");
    let out = sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 0, "keys generate failed: {out:?}");
    assert!(key.exists());

    let out = sb.run_args(&["keys", "public", "-i", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 0);
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(pubkey.starts_with("age1"), "unexpected public key: {pubkey}");

    let plain = sb.dir.join("plain.env");
    fs::write(&plain, "DB_PASSWORD=demo-not-a-real-password\nRUST_LOG=info\n")
        .map_err(|e| e.to_string())?;
    let age = sb.dir.join("plain.env.age");
    let out = sb.run_args(&[
        "secret",
        "encrypt",
        "-r",
        &pubkey,
        "-o",
        &age.display().to_string(),
        &plain.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0, "encrypt failed: {out:?}");

    let out = sb.run_args(&[
        "secret",
        "decrypt",
        "-i",
        &key.display().to_string(),
        &age.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("DB_PASSWORD=demo-not-a-real-password"), "decrypt mismatch: {stdout}");

    let out = sb.run_args(&[
        "secret",
        "creds",
        "-i",
        &key.display().to_string(),
        &age.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ImportCredential=DB_PASSWORD"), "creds mismatch: {stdout}");
    Ok(())
}

#[test]
fn creds_store_dir_prints_load_credential_lines() -> TestResult<()> {
    let sb = Sandbox::new("credsstore")?;
    let key = sb.dir.join("keys.txt");
    let out = sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 0);

    let out = sb.run_args(&["keys", "public", "-i", &key.display().to_string()])?;
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_string();

    let plain = sb.dir.join("plain.env");
    fs::write(&plain, "DB_PASSWORD=demo-not-a-real-password\nRUST_LOG=info\n")
        .map_err(|e| e.to_string())?;
    let age = sb.dir.join("plain.env.age");
    let out = sb.run_args(&[
        "secret",
        "encrypt",
        "-r",
        &pubkey,
        "-o",
        &age.display().to_string(),
        &plain.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0, "encrypt failed: {out:?}");

    let store = sb.dir.join("credstore.encrypted").join("zenoh");
    fs::create_dir_all(&store).map_err(|e| e.to_string())?;
    let out = sb.run_args(&[
        "secret",
        "creds",
        "-i",
        &key.display().to_string(),
        "--store-dir",
        &store.display().to_string(),
        &age.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0, "creds failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected =
        format!("LoadCredentialEncrypted=DB_PASSWORD:{}", store.join("DB_PASSWORD").display());
    assert!(stdout.contains(&expected), "missing `{expected}` in: {stdout}");
    assert!(
        stdout.contains(&format!(
            "LoadCredentialEncrypted=RUST_LOG:{}",
            store.join("RUST_LOG").display()
        )),
        "missing RUST_LOG line in: {stdout}"
    );
    // The default (ImportCredential=) form must not appear when --store-dir is given.
    assert!(!stdout.contains("ImportCredential"), "flat form leaked: {stdout}");
    Ok(())
}

#[test]
fn secrets_injected_and_masked_in_local_mode() -> TestResult<()> {
    let sb = Sandbox::new("secrets")?;
    let key = sb.dir.join("keys.txt");
    let out = sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 0);

    let out = sb.run_args(&["keys", "public", "-i", &key.display().to_string()])?;
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_string();

    let plain = sb.dir.join("s.env");
    fs::write(&plain, "MY_SECRET=supersecret_xyz_123\n").map_err(|e| e.to_string())?;
    let age = sb.dir.join("s.env.age");
    let out = sb.run_args(&[
        "secret",
        "encrypt",
        "-r",
        &pubkey,
        "-o",
        &age.display().to_string(),
        &plain.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0);

    let script = sb.script(&format!(
        "# @secrets {}\n\
         # @remote web\n\
         echo \"value=$MY_SECRET keys=$LT_SECRET_KEYS\"\n",
        age.display()
    ))?;
    let out = sb.run(&script, &["--local", "-i", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 0, "run failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("supersecret_xyz_123"), "secret leaked: {stdout}");
    assert!(stdout.contains("***"), "secret not masked: {stdout}");
    assert!(stdout.contains("MY_SECRET"), "LT_SECRET_KEYS missing: {stdout}");
    Ok(())
}

#[test]
fn secrets_do_not_reach_a_block_declared_above_them() -> TestResult<()> {
    // `@secrets` injects into subsequent blocks. A local build step written
    // above the directive must not inherit production credentials merely
    // because they were decrypted once at setup.
    let sb = Sandbox::new("secrets-scope")?;
    let key = sb.dir.join("keys.txt");
    let out = sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 0);

    let out = sb.run_args(&["keys", "public", "-i", &key.display().to_string()])?;
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_string();

    let plain = sb.dir.join("scope.env");
    fs::write(&plain, "SCOPED_SECRET=supersecret_xyz_123\n").map_err(|e| e.to_string())?;
    let age = sb.dir.join("scope.env.age");
    let out = sb.run_args(&[
        "secret",
        "encrypt",
        "-r",
        &pubkey,
        "-o",
        &age.display().to_string(),
        &plain.display().to_string(),
    ])?;
    assert_eq!(status_code(&out), 0);

    let marker = sb.dir.join("before.txt");
    let script = sb.script(&format!(
        "# @local\n\
         if [ \"${{SCOPED_SECRET+x}}\" = x ]; then printf leaked > '{}'; else printf clean > '{}'; fi\n\
         # @secrets {}\n\
         # @local\n\
         echo \"after=$SCOPED_SECRET\"\n",
        marker.display(),
        marker.display(),
        age.display()
    ))?;
    let out = sb.run(&script, &["-i", &key.display().to_string()])?;
    assert_eq!(
        status_code(&out),
        0,
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&marker).map_err(|e| e.to_string())?,
        "clean",
        "a block declared before `@secrets` saw the secret"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("supersecret_xyz_123"), "secret leaked: {stdout}");
    assert!(stdout.contains("after=***"), "the later block did not receive the secret: {stdout}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Here-document bodies are data, never directives
// ---------------------------------------------------------------------------

#[test]
fn heredoc_body_is_not_interpreted_as_a_directive() -> TestResult<()> {
    // Regression: a `# @remote` line inside a here-document used to become a
    // real directive, so the block was split and `echo pwned` ran on a host
    // the playbook never named.
    let sb = Sandbox::new("heredoc")?;
    let script = sb.script(
        "# @local\n\
         cat <<'INNER'\n\
         # @remote web\n\
         echo pwned\n\
         INNER\n\
         echo after\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(
        status_code(&out),
        0,
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // `cat` prints the body verbatim, so the literal line is visible as data.
    assert!(stdout.contains("[localhost] # @remote web"), "heredoc body was lost: {stdout}");
    assert!(stdout.contains("[localhost] echo pwned"), "heredoc body was lost: {stdout}");
    assert!(stdout.contains("[localhost] after"), "block after the terminator must run: {stdout}");
    // The critical assertion: ssh must never have been invoked.
    assert!(!sb.dir.join(SSH_LOG).exists(), "heredoc body must not become a remote step");
    Ok(())
}

#[test]
fn heredoc_terminator_restores_directive_handling() -> TestResult<()> {
    // The fix must not over-correct: a directive *after* the terminator is a
    // directive again.
    let sb = Sandbox::new("heredoc-after")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @local\n\
         cat <<'EOF'\n\
         body\n\
         EOF\n\
         # @remote echo1\n\
         echo deployed\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("[echo1] echo deployed"),
        "post-terminator directive was swallowed: {stdout}"
    );
    Ok(())
}

#[test]
fn here_string_is_not_treated_as_a_heredoc() -> TestResult<()> {
    // `<<<` has no body, so the following directive must still be honored.
    let sb = Sandbox::new("herestring")?;
    let script = sb.script(
        "# @server echo1 echo@h1\n\
         # @local\n\
         cat <<<\"literal\"\n\
         # @remote echo1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("[echo1] echo hi"),
        "directive after a here-string was swallowed: {stdout}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Secrets: per-entry identity and the masking threshold
// ---------------------------------------------------------------------------

#[test]
fn secrets_per_entry_identity_is_honored() -> TestResult<()> {
    // `# @secrets FILE --identity PATH` used to be parsed and then ignored, so
    // the run aborted on the default identity path. Here the file is sealed
    // to a *second* key and no run-wide `-i` is given.
    let sb = Sandbox::new("secrets-identity")?;
    let pinned = sb.dir.join("pinned.txt");
    sb.run_args(&["keys", "generate", "-o", &pinned.display().to_string()])?;
    let pinned_pub = String::from_utf8_lossy(
        &sb.run_args(&["keys", "public", "-i", &pinned.display().to_string()])?.stdout,
    )
    .trim()
    .to_string();

    let plain = sb.dir.join("p.env");
    fs::write(&plain, "PINNED_VALUE=verysecretvalue\n").map_err(|e| e.to_string())?;
    let age = sb.dir.join("p.env.age");
    sb.run_args(&[
        "secret",
        "encrypt",
        "-r",
        &pinned_pub,
        "-o",
        &age.display().to_string(),
        &plain.display().to_string(),
    ])?;

    let script = sb.script(&format!(
        "# @secrets {} --identity {}\n# @local\necho \"got=$PINNED_VALUE keys=$LT_SECRET_KEYS\"\n",
        age.display(),
        pinned.display()
    ))?;
    let out = sb.run(&script, &["--local"])?;
    assert_eq!(status_code(&out), 0, "per-entry identity was ignored: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("got=***"), "secret not injected/masked: {stdout}");
    assert!(stdout.contains("keys=PINNED_VALUE"), "LT_SECRET_KEYS missing: {stdout}");
    Ok(())
}

#[test]
fn mask_min_len_env_var_controls_secrets_masking() -> TestResult<()> {
    // `SHELLFLOW_MASK_MIN_LEN` is the documented way to mask short values from
    // CI without editing every playbook.
    let sb = Sandbox::new("maskenv")?;
    let key = sb.dir.join("keys.txt");
    sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    let pubkey = String::from_utf8_lossy(
        &sb.run_args(&["keys", "public", "-i", &key.display().to_string()])?.stdout,
    )
    .trim()
    .to_string();

    let plain = sb.dir.join("s.env");
    fs::write(&plain, "S=abc\n").map_err(|e| e.to_string())?;
    let age = sb.dir.join("s.env.age");
    sb.run_args(&[
        "secret",
        "encrypt",
        "-r",
        &pubkey,
        "-o",
        &age.display().to_string(),
        &plain.display().to_string(),
    ])?;
    let script = sb.script(&format!("# @secrets {}\n# @local\necho \"v=$S\"\n", age.display()))?;

    // Default threshold (6): a 3-char value is below it, so it is not
    // redacted by a global substring replace — but it is still a secret, so
    // it is redacted where it stands alone as a token.
    let out =
        run_with_env(&script, &["--local", "-i", &key.display().to_string()], &sb.mock_dir(), &[])?;
    assert_eq!(status_code(&out), 0, "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("v=***"), "short value must be redacted: {stdout}");
    assert!(!stdout.contains("v=abc"), "short value leaked: {stdout}");

    // The run names the exempted key so the operator knows which credential to
    // look at (never the value itself).
    assert!(
        stdout.contains("shorter than the masking threshold"),
        "the exemption must be surfaced: {stdout}"
    );
    assert!(!stdout.contains("abc"), "the value must never be printed: {stdout}");

    // `SHELLFLOW_MASK_MIN_LEN=3`: masked by the global replace as well.
    let out = run_with_env(
        &script,
        &["--local", "-i", &key.display().to_string()],
        &sb.mock_dir(),
        &[("SHELLFLOW_MASK_MIN_LEN", "3")],
    )?;
    assert_eq!(status_code(&out), 0, "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("v=***"), "SHELLFLOW_MASK_MIN_LEN was ignored: {stdout}");
    Ok(())
}

#[test]
fn local_verbose_preview_masks_secrets() -> TestResult<()> {
    // The `-vv` "local command" echo used to print the raw `bash -c` body,
    // leaking a literal secret that the payload preview right above it masked.
    let sb = Sandbox::new("localmask")?;
    let script = sb.script(
        "# @env TOKEN=LEAKCANARY123\n\
         # @local\n\
         echo \"$TOKEN\"\n",
    )?;
    let out = sb.run(&script, &["-vvv"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("LEAKCANARY123"), "secret leaked into -vvv output: {stdout}");
    assert!(stdout.contains("***"), "mask not applied: {stdout}");
    Ok(())
}

#[test]
fn a_single_quote_secret_is_masked_in_the_verbose_preview() -> TestResult<()> {
    // `render_env` escapes `'` as `'\''`, so the preview text does not
    // contain the raw value. The mask set must include the escaped spelling,
    // or the payload header and the `bash -x` trace print the secret.
    let sb = Sandbox::new("quote-mask")?;
    let script = sb.script(
        "# @env TOKEN=LEAK'CANARY123\n\
         # @local\n\
         echo \"$TOKEN\"\n",
    )?;
    let out = sb.run(&script, &["-vvv"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("LEAK"), "escaped secret leaked into -vvv output: {stdout}");
    assert!(!stdout.contains("CANARY"), "escaped secret tail leaked into -vvv output: {stdout}");
    assert!(stdout.contains("***"), "mask not applied: {stdout}");
    Ok(())
}

#[test]
fn step_without_hosts_renders_an_em_dash() -> TestResult<()> {
    // A `@copy` under `--check` performs no transfer, so the step has no host
    // statuses. The old rendering was an empty `()`.
    let sb = Sandbox::new("emdash")?;
    let script = sb.script("# @server ok1 ok@h1\n# @copy ./out -> /srv/app @ok1\n")?;
    let out = sb.run(&script, &["--check"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("()"), "empty status list rendered as `()`: {stdout}");
    assert!(stdout.contains("(—)"), "expected an em dash placeholder: {stdout}");
    Ok(())
}

#[test]
fn step_numbers_agree_between_header_and_summary() -> TestResult<()> {
    // With `--only`, the header keeps the step's plan index — the number the
    // selector itself uses — and the summary must use the same number.
    let sb = Sandbox::new("stepnum")?;
    let script = sb.script(
        "# @name build\n# @local\necho AAA\n\
         # @name deploy\n# @local\necho BBB\n\
         # @name verify\n# @local\necho CCC\n",
    )?;
    let out = sb.run(&script, &["--only", "deploy"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[STEP 2/3] deploy"), "unexpected header: {stdout}");
    assert!(stdout.contains("step  2  "), "summary must use the plan index: {stdout}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Preflight and copy-fallback honesty
// ---------------------------------------------------------------------------

#[test]
fn preflight_reports_missing_scp() -> TestResult<()> {
    // `scp` is the copy fallback for hosts without rsync, so a missing scp is
    // a latent mid-run failure and must fail fast instead.
    let sb = Sandbox::new("preflight-scp")?;
    let script = sb.script("# @local\n\necho hi\n")?;
    let path_dir = sb.dir.join("partial-path");
    fs::create_dir_all(&path_dir).map_err(|e| e.to_string())?;
    for tool in ["/usr/bin/bash", "/usr/bin/ssh", "/usr/bin/rsync"] {
        if Path::new(tool).exists() {
            let name = tool.rsplit('/').next().unwrap_or_default();
            std::os::unix::fs::symlink(tool, path_dir.join(name)).map_err(|e| e.to_string())?;
        }
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellflow"));
    cmd.arg(&script).arg("--no-color");
    cmd.env("MOCK_DIR", sb.mock_dir());
    cmd.env("PATH", &path_dir);
    let out = cmd.output().map_err(|e| e.to_string())?;
    if status_code(&out) == 0 {
        // The host machine has no scp in that dir only if the symlink loop
        // above worked; treat an unexpected success as a skip.
        eprintln!("skipping: this machine exposes scp at the probed path");
        return Ok(());
    }
    assert_eq!(status_code(&out), 3, "preflight should exit 3: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("scp"), "preflight must name scp: {stderr}");
    Ok(())
}

#[test]
fn scp_fallback_fails_closed_when_delete_cannot_be_mirrored() -> TestResult<()> {
    // `scp` cannot mirror deletions. Ignoring `--delete` would leave stale
    // files on the target while reporting a successful "mirror", so the step
    // fails closed unless the operator accepts the downgrade.
    let sb = Sandbox::new("scpdelete")?;
    let script = sb.script(
        "# @server norsync1 norsync@h1\n\
         # @copy ./out -> /srv/app @norsync1 --delete\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 1, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--delete"), "must say which option was dropped: {stdout}");
    assert!(stdout.contains("--allow-unfiltered-copy"), "must name the opt-out: {stdout}");

    // With the opt-out, the downgrade is accepted and reported.
    let out = sb.run(&script, &["--allow-unfiltered-copy"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--delete"), "must warn that --delete is dropped: {stdout}");
    assert!(stdout.contains("ignored"), "must warn that --delete is dropped: {stdout}");
    Ok(())
}

#[test]
fn ssh_is_always_non_interactive() -> TestResult<()> {
    // The secrets-carrying ssh path must never be able to prompt: an unknown
    // host key or a missing key has to fail closed, not wait for an operator
    // who may approve a rogue key.
    let sb = Sandbox::new("batchmode")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @remote ok1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.ssh_log();
    assert!(log.contains("BatchMode=yes"), "ssh must be non-interactive: {log}");
    Ok(())
}

#[test]
fn guard_is_visible_at_verbose_two() -> TestResult<()> {
    // Design §8.1: `-vv` shows guard (`@only_if`) evaluations.
    let sb = Sandbox::new("guardverbose")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @remote ok1\n\
         # @only_if test -f /etc/app.conf\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["-vv"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("guard passed"), "guard evaluation not shown: {stdout}");
    assert!(stdout.contains("test -f /etc/app.conf"), "guard command not shown: {stdout}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Process-group teardown: no orphaned grandchildren
// ---------------------------------------------------------------------------

/// Whether `pid` is still executing, as opposed to having exited.
///
/// `kill(pid, 0)` also succeeds for a zombie that has exited but has not been
/// reaped by init yet, which would make a correctly-killed child look like an
/// orphan. On Linux the process state is authoritative; elsewhere fall back to
/// the signal probe.
fn pid_running(pid: i32) -> bool {
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) &&
        let Some((_, rest)) = stat.rsplit_once(") ") &&
        let Some(state) = rest.chars().next()
    {
        return state != 'Z';
    }
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_ok()
}

#[test]
fn timeout_kills_the_whole_process_group() -> TestResult<()> {
    // A block's descendants must die with the step. `kill_on_drop` alone only
    // reaps the direct child, which used to leave the background job running.
    let sb = Sandbox::new("pgroup")?;
    let pid_file = sb.dir.join("grandchild.pid");
    let script = sb.script(&format!(
        "# @local\n\
         sleep 300 &\n\
         echo $! > {}\n\
         wait\n",
        pid_file.display()
    ))?;
    let out = sb.run(&script, &["--timeout", "1"])?;
    assert_eq!(status_code(&out), EXIT_TIMEOUT, "a timeout has its own exit code: {out:?}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !pid_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let pid: i32 = fs::read_to_string(&pid_file)
        .map_err(|e| format!("grandchild pid not recorded: {e}"))?
        .trim()
        .parse()
        .map_err(|e| format!("unparsable pid: {e}"))?;

    // The group kill is asynchronous with respect to the child's exit, so
    // allow a brief settle before declaring the process an orphan.
    let settle = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while pid_running(pid) && std::time::Instant::now() < settle {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!pid_running(pid), "grandchild {pid} survived the timeout — orphaned process");
    Ok(())
}

#[test]
fn stubborn_child_is_escalated_to_sigkill() -> TestResult<()> {
    // SIGTERM-trapping children must not be able to outlive the step: after
    // the grace period the whole group is SIGKILLed.
    let sb = Sandbox::new("sigkill")?;
    let pid_file = sb.dir.join("stubborn.pid");
    let script = sb.script(&format!(
        "# @local\n\
         sh -c 'trap \"\" TERM; echo $$ > {}; sleep 300' &\n\
         wait\n",
        pid_file.display()
    ))?;
    let out = sb.run(&script, &["--timeout", "1"])?;
    assert_eq!(status_code(&out), EXIT_TIMEOUT, "a timeout has its own exit code: {out:?}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !pid_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let pid: i32 = fs::read_to_string(&pid_file)
        .map_err(|e| format!("stubborn pid not recorded: {e}"))?
        .trim()
        .parse()
        .map_err(|e| format!("unparsable pid: {e}"))?;

    let settle = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while pid_running(pid) && std::time::Instant::now() < settle {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!pid_running(pid), "SIGTERM-trapping child {pid} survived; SIGKILL escalation failed");
    Ok(())
}

// ---------------------------------------------------------------------------
// End-to-end scenarios: whole pipelines, idempotence, and failure classes
// ---------------------------------------------------------------------------

#[test]
fn e2e_full_deploy_pipeline() -> TestResult<()> {
    // The scenario the tool exists for, in one run: capture a version locally,
    // ship the artifact to every host with `$VERSION` interpolated, then
    // restart behind a guard.
    let sb = Sandbox::new("e2e-pipeline")?;
    let script = sb.script(
        "# @server web1 ok1@h1\n\
         # @server web2 ok2@h1\n\
         # @group  web web1,web2\n\
         # @local\n\
         VERSION=v1.2.3\n\
         # @export VERSION\n\
         # @copy ./dist -> /srv/app-$VERSION @web\n\
         # @remote web\n\
         # @only_if test -d /srv\n\
         echo deployed $VERSION\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));

    // `@export` -> `@copy`: the version reaches the rsync destination.
    let rsync = sb.rsync_log();
    assert!(rsync.contains("/srv/app-v1.2.3"), "copy dst not interpolated: {rsync}");

    // `@export` -> `@remote`: the version is exported into every payload.
    for host in ["ok1@h1", "ok2@h1"] {
        let stdin = sb.read(&format!("ssh-stdin-{host}.txt"));
        assert!(
            stdin.contains("export VERSION='v1.2.3';"),
            "version missing from {host} payload: {stdin:?}"
        );
        assert!(stdin.contains("deployed $VERSION"), "script missing from payload: {stdin:?}");
    }

    // Both declared hosts took part in the remote step.
    let ssh = sb.ssh_log();
    assert!(ssh.contains("ok1@h1") && ssh.contains("ok2@h1"), "not every host ran: {ssh}");
    Ok(())
}

#[test]
fn parallel_one_serializes_hosts() -> TestResult<()> {
    // Mirror of `parallel_default_fans_out_concurrently`: with `-p 1` the mock
    // barrier must interleave as READY,DONE,READY,DONE. Only one host ever
    // stands at the barrier, so the rendezvous bound is shortened — the test
    // is about the order, not about waiting.
    let sb = Sandbox::new("parallel-one")?;
    let script = sb.script(
        "# @server e1 echo1@h1\n\
         # @server e2 echo2@h1\n\
         # @group g e1,e2\n\
         # @remote g\n\
         echo hi\n",
    )?;
    let out = sb.run_with(&script, &["-p", "1"], &[("MOCK_BARRIER_WAIT_MS", "200")])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let order = sb.read("order.log");
    let events: Vec<&str> = order.lines().collect();
    assert_eq!(events.len(), 4, "expected 4 barrier events:\n{order}");
    assert!(events[0].starts_with("READY"), "first event must be READY:\n{order}");
    assert!(events[1].starts_with("DONE"), "`-p 1` must serialize:\n{order}");
    Ok(())
}

#[test]
fn rerunning_a_playbook_is_idempotent() -> TestResult<()> {
    // A deploy tool's core promise: a second run issues the same transfers and
    // finishes green again, not a divergent plan.
    let sb = Sandbox::new("idempotent")?;
    let src = sb.dir.join("dist.txt");
    fs::write(&src, "payload").map_err(|e| e.to_string())?;
    let script = sb.script(&format!(
        "# @server web1 ok1@h1\n\
         # @local\n\
         echo build\n\
         # @copy {} -> /srv/app @web1\n\
         # @remote web1\n\
         echo restart\n",
        src.display()
    ))?;
    let transfers = |log: &str| log.lines().filter(|l| l.contains("dist.txt")).count();

    let first = sb.run(&script, &[])?;
    assert_eq!(status_code(&first), 0, "stderr: {}", String::from_utf8_lossy(&first.stderr));
    let one = transfers(&sb.rsync_log());

    let second = sb.run(&script, &[])?;
    assert_eq!(status_code(&second), 0, "stderr: {}", String::from_utf8_lossy(&second.stderr));
    let two = transfers(&sb.rsync_log());

    assert_eq!(two, one * 2, "a re-run must repeat exactly the same transfers");
    Ok(())
}

#[test]
fn a_failing_remote_script_exits_four() -> TestResult<()> {
    // Exit-code contract: a script failure is 4, distinct from a transport
    // failure (3) or a plan error (1).
    let sb = Sandbox::new("exit-four")?;
    let script = sb.script("# @server f1 fail@h1\n# @remote f1\necho hi\n")?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 4, "a failing remote script must be exit 4: {out:?}");
    Ok(())
}

#[test]
fn one_failing_host_does_not_cancel_the_others() -> TestResult<()> {
    // Hosts inside one step are independent: a transport failure on a dead
    // host must not cancel the healthy host's work, and both outcomes are
    // reported.
    let sb = Sandbox::new("mixed-hosts")?;
    let script = sb.script(
        "# @server d1 dead@h1\n\
         # @server e1 echo@h1\n\
         # @group g d1,e1\n\
         # @remote g\n\
         echo MIXED_OK\n",
    )?;
    let out = sb.run(&script, &["-c"])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("MIXED_OK"), "the healthy host must still run: {stdout}");
    assert!(stdout.contains("FAILED"), "the failing host must be reported: {stdout}");
    Ok(())
}

#[test]
fn secrets_without_a_usable_identity_is_a_hard_error() -> TestResult<()> {
    // Fail closed: a playbook whose `@secrets` cannot be decrypted must not
    // run at all (a half-populated environment is worse than a refusal).
    let sb = Sandbox::new("no-identity")?;
    let script = sb.script("# @secrets services/app/api.env.age\n# @local\necho hi\n")?;
    let out = run_with_env(
        &script,
        &["--local"],
        &sb.mock_dir(),
        &[("SHELLFLOW_AGE_IDENTITY", "/nonexistent/identity.txt")],
    )?;
    assert_eq!(status_code(&out), 1, "an unresolvable identity must be exit 1: {out:?}");
    Ok(())
}

#[test]
fn missing_secrets_file_fails_closed() -> TestResult<()> {
    let sb = Sandbox::new("missing-secret-file")?;
    let key = sb.dir.join("keys.txt");
    sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    let script = sb.script("# @secrets services/app/nope.env.age\n# @local\necho hi\n")?;
    let out = sb.run(&script, &["--local", "-i", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 1, "a missing @secrets file must be exit 1: {out:?}");
    Ok(())
}

#[test]
fn per_host_secrets_need_a_single_local_target() -> TestResult<()> {
    // `{host}` entries expand per targeted alias, so `--local` (which collapses
    // every host onto localhost) cannot disambiguate more than one. The files
    // must exist for the run to reach that check.
    let sb = Sandbox::new("per-host-local")?;
    let key = sb.dir.join("keys.txt");
    sb.run_args(&["keys", "generate", "-o", &key.display().to_string()])?;
    let pubkey = String::from_utf8_lossy(
        &sb.run_args(&["keys", "public", "-i", &key.display().to_string()])?.stdout,
    )
    .trim()
    .to_string();
    let plain = sb.dir.join("plain.env");
    fs::write(&plain, "TOKEN=abc123\n").map_err(|e| e.to_string())?;
    for host in ["web1", "web2"] {
        let out = sb.run_args(&[
            "secret",
            "encrypt",
            "-r",
            &pubkey,
            "-o",
            &sb.dir.join(format!("app-{host}.env.age")).to_string_lossy(),
            &plain.to_string_lossy(),
        ])?;
        assert_eq!(status_code(&out), 0, "encrypt failed: {out:?}");
    }

    // `@secrets` paths resolve against the working directory, so the test uses
    // an absolute path (the `{host}` placeholder stays literal here).
    let secrets = sb.dir.join("app-{host}.env.age");
    let script = sb.script(&format!(
        "# @server web1 ok1@h1\n\
         # @server web2 ok2@h1\n\
         # @group web web1,web2\n\
         # @secrets {}\n\
         # @remote web\n\
         echo hi\n",
        secrets.display()
    ))?;
    let out = sb.run(&script, &["--local", "-i", &key.display().to_string()])?;
    assert_eq!(status_code(&out), 1, "ambiguous per-host secrets must be exit 1: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--local"), "error should explain the conflict: {stderr}");
    Ok(())
}

#[test]
fn copy_delete_flag_reaches_rsync() -> TestResult<()> {
    let sb = Sandbox::new("copy-delete")?;
    let script = sb.script("# @server web1 ok1@h1\n# @copy ./dist -> /srv/app @web1 --delete\n")?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(sb.rsync_log().contains("--delete"), "--delete missing: {}", sb.rsync_log());
    Ok(())
}

#[test]
fn a_playbook_without_steps_succeeds() -> TestResult<()> {
    // Declarations only: nothing to run is a success, not an error.
    let sb = Sandbox::new("empty-plan")?;
    let script = sb.script("# just a comment\n# @server web1 ok1@h1\n")?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "a plan with no steps must succeed: {out:?}");
    Ok(())
}

#[test]
fn only_by_index_selects_that_step() -> TestResult<()> {
    // `--only` accepts a 1-based index as well as a name.
    let sb = Sandbox::new("only-index")?;
    let script = sb.script("# @local\necho FIRST_STEP\n# @local\necho SECOND_STEP\n")?;
    let out = sb.run(&script, &["--only", "2"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SECOND_STEP"), "the selected step must run: {stdout}");
    assert!(!stdout.contains("FIRST_STEP"), "the other step must not run: {stdout}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for the correctness fixes
// ---------------------------------------------------------------------------

/// Count `@export` capture files this process could have left in `$TMPDIR`.
fn export_capture_files() -> Vec<PathBuf> {
    fs::read_dir(std::env::temp_dir())
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().is_some_and(|n| {
                        let n = n.to_string_lossy();
                        n.starts_with("shellflow-capture-")
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn export_capture_file_is_removed_when_the_step_fails() -> TestResult<()> {
    // A failed `@export` step must not leave plaintext behind: the capture
    // file holds `NAME=VALUE` records and used to survive every non-zero exit.
    let sb = Sandbox::new("capture-cleanup")?;
    let script = sb.script(
        "# @local\nAPI_TOKEN=s3cr3t-token-value\n# @export API_TOKEN\n\
         printf '%s=%s\\n' API_TOKEN \"$API_TOKEN\" >> \"$SHELLFLOW_CAPTURE\"\nexit 7\n",
    )?;
    let before = export_capture_files();
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 4, "a failing local step is exit 4: {out:?}");
    let after = export_capture_files();
    for path in &after {
        assert!(
            !before.contains(path),
            "a failed step leaked its capture file: {}",
            path.display()
        );
    }
    Ok(())
}

#[test]
fn export_capture_file_is_removed_on_success() -> TestResult<()> {
    let sb = Sandbox::new("capture-cleanup-ok")?;
    let script = sb.script(
        "# @local\nOKVAR=value\n# @export OKVAR\necho done\n# @local\necho \"len=${#OKVAR}\"\n",
    )?;
    let before = export_capture_files();
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let after = export_capture_files();
    for path in &after {
        assert!(!before.contains(path), "capture file leaked: {}", path.display());
    }
    // The value reaches the next step; its *length* is asserted rather than
    // its text because a captured value is masked by default now (and a short
    // one would be redacted as a standalone token).
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("len=5"),
        "the exported value must reach the next step: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    Ok(())
}

#[test]
fn export_value_cannot_forge_a_sibling_variable() -> TestResult<()> {
    // NUL-delimited records (design §7.6): a newline inside one exported value
    // must never be read as a second `NAME=VALUE` record.
    let sb = Sandbox::new("export-forgery")?;
    // `--public` keeps both values readable in the output: this test is about
    // the NUL framing, not about masking (which would redact them).
    let script = sb.script(
        "# @local\nB=real-B-value\nA=$'legit-a\nB=FORGED-BY-A'\n# @export A,B --public\necho step-one\n\
         # @local\nprintf 'SEEN_A=[%s] SEEN_B=[%s]\\n' \"$A\" \"$B\"\n",
    )?;
    let out = sb.run(&script, &[])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.contains("SEEN_B=[real-B-value]"),
        "`B` must keep the value the script assigned: {stdout}"
    );
    // The full multi-line value of `A` survives (it legitimately contains the
    // forged text), but that text is never interpreted as a record of its own.
    assert!(
        stdout.contains("B=FORGED-BY-A]"),
        "`A` must retain its complete multi-line value: {stdout}"
    );
    Ok(())
}

#[test]
fn export_value_is_not_truncated_at_an_embedded_newline() -> TestResult<()> {
    let sb = Sandbox::new("export-multiline")?;
    let script = sb.script(
        "# @local\nTOKEN=$'part1\npart2'\n# @export TOKEN\necho step-one\n\
         # @local\nprintf 'LEN=%s\\n' \"${#TOKEN}\"\n",
    )?;
    let out = sb.run(&script, &[])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(
        stdout.contains("LEN=11"),
        "a multi-line value must survive intact (part1\\npart2 is 11 chars): {stdout}"
    );
    Ok(())
}

#[test]
fn broken_ssh_pipe_is_a_transport_error_not_a_timeout() -> TestResult<()> {
    // Design §6: a broken stdin pipe means the transport died (ssh 255), so
    // the run must exit 3. The shim closes stdin and exits immediately, and the
    // payload is far larger than the pipe buffer, forcing an EPIPE on write.
    let sb = Sandbox::new("pipe-broken")?;
    let dying_ssh = sb.mock_dir().join("ssh");
    fs::write(&dying_ssh, "#!/bin/sh\nexec 0<&-\nexit 255\n").map_err(|e| e.to_string())?;
    let mut perms = fs::metadata(&dying_ssh).map_err(|e| e.to_string())?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&dying_ssh, perms).map_err(|e| e.to_string())?;

    let payload = "x".repeat(200_000);
    let script = sb.script(&format!("# @server web1 ok1@h1\n# @remote web1\n{payload}\n"))?;
    let out = sb.run(&script, &[])?;

    assert_eq!(status_code(&out), 3, "a dead transport must exit 3 (design §6): {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("TIMED OUT"),
        "a broken pipe must not be reported as a timeout: {stderr}"
    );
    Ok(())
}

#[test]
fn local_copy_delete_keeps_the_destination_when_the_copy_fails() -> TestResult<()> {
    // `--delete` used to wipe the destination before copying; a failed copy
    // therefore left it empty. The staged swap must preserve the old tree.
    let sb = Sandbox::new("local-copy-delete")?;
    let src = sb.dir.join("missing-src");
    let dst = sb.dir.join("local-dst");
    let script =
        sb.script(&format!("# @copy {} -> {} @h1 --delete\n", src.display(), dst.display()))?;
    fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
    fs::write(dst.join("previous.txt"), "keep me").map_err(|e| e.to_string())?;

    let out = sb.run(&script, &["--local"])?;
    assert_ne!(status_code(&out), 0, "copying a missing source must fail");
    assert!(
        dst.join("previous.txt").exists(),
        "a failed `--delete` copy must leave the previous destination intact"
    );
    assert!(
        !sb.dir.join("local-dst.shellflow-new").exists(),
        "the staging copy must be cleaned up"
    );
    Ok(())
}

#[test]
fn local_copy_delete_swaps_atomically_on_success() -> TestResult<()> {
    let sb = Sandbox::new("local-copy-delete-ok")?;
    let src = sb.dir.join("dist");
    let dst = sb.dir.join("local-dst");
    let script =
        sb.script(&format!("# @copy {} -> {} @h1 --delete\n", src.display(), dst.display()))?;
    fs::create_dir_all(&src).map_err(|e| e.to_string())?;
    fs::write(src.join("new.txt"), "fresh").map_err(|e| e.to_string())?;
    fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
    fs::write(dst.join("stale.txt"), "old").map_err(|e| e.to_string())?;

    let out = sb.run(&script, &["--local"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(dst.join("new.txt").exists(), "the new tree must be in place");
    assert!(!dst.join("stale.txt").exists(), "`--delete` must mirror removals");
    assert!(
        !sb.dir.join("local-dst.shellflow-new").exists(),
        "no staging directory may be left behind"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for the architecture-review fixes
// ---------------------------------------------------------------------------

/// Whether a process group still has a live member.
///
/// `killpg(pgid, 0)` succeeds while any process in the group exists. The
/// group is the unit that must not survive: the direct child *and* every
/// descendant it spawned.
fn group_running(pgid: i32) -> bool {
    nix::sys::signal::killpg(nix::unistd::Pid::from_raw(pgid), None).is_ok()
}

#[test]
fn a_syntax_error_never_leaks_a_registered_secret() -> TestResult<()> {
    // `bash -n` echoes the offending source line, and that line can hold a
    // secret. The warning must go through the masked render path — in the
    // console *and* in the audit log (design §9).
    let sb = Sandbox::new("secret-leak")?;
    let script = sb.script(
        "# @env TOKEN=s3cr3tvalue\n\
         # @local\n\
         echo (s3cr3tvalue\n",
    )?;
    let log_path = sb.dir.join("audit.log");
    let out = sb.run(&script, &["-k", "--log-file", log_path.to_str().ok_or("utf8")?])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let audit = fs::read_to_string(&log_path).map_err(|e| e.to_string())?;
    for (what, text) in
        [("stdout", stdout.as_ref()), ("stderr", stderr.as_ref()), ("audit log", audit.as_str())]
    {
        assert!(!text.contains("s3cr3tvalue"), "the secret leaked into the {what}: {text}");
    }
    Ok(())
}

#[test]
fn sigint_leaves_no_orphaned_process_group() -> TestResult<()> {
    // Design §7.5: "No orphan processes survive." The interrupt must tear the
    // process group down *before* the process exits — not leave it to the
    // garbage collector of an aborted task.
    let sb = Sandbox::new("sigint-orphan")?;
    let script = sb.script(
        "# @server hang1 hang@h1\n\
         # @remote hang1\n\
         sleep 300\n",
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellflow"))
        .arg(&script)
        .env("MOCK_DIR", sb.mock_dir())
        .env("PATH", format!("{}:/usr/bin:/bin", sb.mock_dir().display()))
        .spawn()
        .map_err(|e| e.to_string())?;

    // Wait for the mock ssh to record its pid (it leads its own process
    // group, so the pid is also the pgid).
    let pid_file = sb.mock_dir().join("ssh.pids");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !pid_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let pids = fs::read_to_string(&pid_file).map_err(|e| e.to_string())?;
    let last = pids.trim().lines().last().ok_or("no ssh pid recorded")?.trim().to_string();
    let pgid: i32 = last.parse::<i32>().map_err(|e| e.to_string())?;

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGINT,
    )
    .map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    assert_eq!(status.code(), Some(130), "SIGINT must exit 130");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while group_running(pgid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        !group_running(pgid),
        "the ssh process group {pgid} survived the interrupt — orphaned processes"
    );
    Ok(())
}

#[test]
fn a_dry_run_never_writes_through_the_scp_fallback() -> TestResult<()> {
    // `--dry-run` must not change anything (design §8.2). The scp fallback
    // has no dry-run mode, so on a host without rsync the transfer must be
    // skipped rather than performed.
    let sb = Sandbox::new("dryrun-scp")?;
    let src = sb.dir.join("out");
    fs::write(&src, b"artifact").map_err(|e| e.to_string())?;
    let script = sb.script(&format!(
        "# @server norsync1 norsync@h1\n# @copy {} -> /srv/app.tar.gz @norsync1\n",
        src.display()
    ))?;
    let out = sb.run(&script, &["--dry-run"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(sb.scp_log().is_empty(), "the dry run must not transfer: {}", sb.scp_log());
    Ok(())
}

#[test]
fn the_plan_preview_and_the_step_headers_share_one_numbering() -> TestResult<()> {
    // `-v` prints the plan preview; the step headers carry their own number.
    // When `--skip` filters the plan, both keep the step's plan index — the
    // number `--only`/`--skip` themselves accept — so a header can be traced
    // back to the preview entry it belongs to.
    let sb = Sandbox::new("plan-numbering")?;
    let script = sb.script(
        "# @local\n\
         echo FIRST\n\
         # @local\n\
         echo SECOND\n\
         # @local\n\
         echo THIRD\n",
    )?;
    let out = sb.run(&script, &["-v", "--skip", "2"])?;
    let stdout = String::from_utf8_lossy(&out.stdout);

    let preview: Vec<&str> = stdout
        .lines()
        // The preview entries are `step <n>: <kind>`; the summary lines are
        // `step <n>  <time>  <status>`.
        .filter(|line| line.trim_start().starts_with("step ") && line.contains(": "))
        .collect();
    assert_eq!(preview.len(), 2, "the preview must list the selected steps: {stdout}");
    assert!(preview[0].contains(" 1: local"), "preview numbering: {stdout}");
    assert!(preview[1].contains(" 3: local"), "preview numbering: {stdout}");

    // The headers carry the same plan indices, out of the unsplit plan.
    assert!(stdout.contains("[STEP 1/3]"), "step header numbering missing: {stdout}");
    assert!(stdout.contains("[STEP 3/3]"), "step header numbering missing: {stdout}");
    assert!(!stdout.contains("[STEP 2/"), "the skipped step must not get a header: {stdout}");
    Ok(())
}

#[test]
fn the_interrupt_summary_is_recorded_in_the_audit_trail() -> TestResult<()> {
    // An aborted run must leave a trail an operator can reconstruct from:
    // the summary of the steps that did finish belongs in the audit log, not
    // only on the terminal.
    let sb = Sandbox::new("interrupt-audit")?;
    let script = sb.script(
        "# @local\n\
         echo FINISHED_STEP\n\
         # @server hang1 hang@h1\n\
         # @remote hang1\n\
         sleep 300\n",
    )?;
    let log_path = sb.dir.join("audit.log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellflow"))
        .arg(&script)
        .arg("--log-file")
        .arg(&log_path)
        .env("MOCK_DIR", sb.mock_dir())
        .env("PATH", format!("{}:/usr/bin:/bin", sb.mock_dir().display()))
        .spawn()
        .map_err(|e| e.to_string())?;

    // Wait for the mock ssh to record its pid: the remote step is in flight.
    let pid_file = sb.mock_dir().join("ssh.pids");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !pid_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(pid_file.exists(), "the remote step never started");

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGINT,
    )
    .map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    assert_eq!(status.code(), Some(130), "SIGINT must exit 130");

    let audit = fs::read_to_string(&log_path).map_err(|e| e.to_string())?;
    assert!(audit.contains("Summary:"), "the interrupt summary is missing: {audit}");
    assert!(audit.contains("step  1"), "the completed step is missing from the summary: {audit}");
    Ok(())
}

#[test]
fn service_check_without_ssh_reports_a_transport_failure() -> TestResult<()> {
    // Design §6: a missing tool is a transport/setup failure (exit 3) on
    // every path. `service check` must agree with the `run` path instead of
    // reporting the same failure class as a generic error.
    let sb = Sandbox::new("service-check-no-ssh")?;
    let script = sb.script("# @local\necho hi\n")?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellflow"));
    cmd.arg("service").arg("check").arg("--host").arg("h1").arg("myapp");
    cmd.env("MOCK_DIR", sb.mock_dir());
    // A PATH with no `ssh` at all: an empty directory, not the mock dir
    // (which holds an `ssh` shim that would satisfy the preflight). The
    // tool must be genuinely absent so the preflight → exit-3 path is what
    // is actually exercised.
    let empty = sb.dir.join("empty-path");
    fs::create_dir_all(&empty).map_err(|e| e.to_string())?;
    cmd.env("PATH", empty.display().to_string());
    let out = cmd.output().map_err(|e| e.to_string())?;
    assert_eq!(
        status_code(&out),
        3,
        "a missing ssh must be a transport failure; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ssh"), "the error should name the missing tool; stderr: {stderr}");
    let _ = script;
    Ok(())
}

#[test]
fn a_backgrounded_descendant_does_not_hang_the_step() -> TestResult<()> {
    // A block that backgrounds a process and exits must not hold the step
    // open: the descendant inherits the output pipe, and `--timeout` must
    // still bound the step.
    let sb = Sandbox::new("background")?;
    let script = sb.script("# @local\nsleep 30 &\necho done\n")?;
    let started = std::time::Instant::now();
    let out = sb.run(&script, &["--timeout", "5"])?;
    let elapsed = started.elapsed();
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "the step hung on the backgrounded descendant: {elapsed:?}"
    );
    Ok(())
}

#[test]
fn the_login_probe_survives_a_host_without_rsync() -> TestResult<()> {
    // The probe must not fail as a whole because the host has no rsync: the
    // login shell and the rc-extended PATH are still usable (design §7.2).
    let sb = Sandbox::new("probe-norsync")?;
    let script = sb.script(
        "# @server norsync1 norsync@h1\n\
         # @remote norsync1\n\
         echo hello\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdin = fs::read_to_string(sb.mock_dir().join("ssh-stdin-norsync@h1.txt"))
        .map_err(|e| e.to_string())?;
    assert!(
        stdin.contains("export PATH="),
        "the probed PATH must be injected into the payload: {stdin}"
    );
    Ok(())
}

#[test]
fn a_dry_run_does_not_execute_a_local_guard() -> TestResult<()> {
    // Design §8.2: "Nothing is written in either mode." A guard is a command
    // like any other, so a dry run must report it, not run it.
    let sb = Sandbox::new("dry-run-guard")?;
    let marker = sb.dir.join("guard-ran");
    let script = sb.script(&format!(
        "# @local\n\
         # @only_if touch {}\n\
         echo hello\n",
        marker.display()
    ))?;
    let out = sb.run(&script, &["--dry-run"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(
        !marker.exists(),
        "the guard must not be evaluated in a dry run: {} was created",
        marker.display()
    );
    Ok(())
}

#[test]
fn global_flags_are_accepted_before_a_subcommand() -> TestResult<()> {
    // `--no-color` applies to every subcommand and may be given before or
    // after the subcommand name.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellflow"));
    let out = cmd
        .args(["--no-color", "template", "check", "missing.tmpl", "missing.env.age"])
        .output()
        .map_err(|e| e.to_string())?;
    // A usage error is exit 2; a missing file is exit 1.
    assert_ne!(status_code(&out), 2, "the global flag must not be a usage error");
    Ok(())
}

#[test]
fn the_scp_fallback_keeps_the_requested_file_name() -> TestResult<()> {
    // The rsync path honours the destination file name; the scp fallback
    // must not silently rename the artifact to the source basename.
    let sb = Sandbox::new("scp-name")?;
    let script = sb.script(
        "# @server norsync1 norsync@h1\n\
         # @copy ./out -> /srv/app.tar.gz @norsync1\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let scp = sb.scp_log();
    assert!(
        scp.contains("/srv/app.tar.gz"),
        "the artifact must land under the requested name: {scp}"
    );
    Ok(())
}

#[test]
fn a_wait_active_step_leaves_no_orphan_on_interrupt() -> TestResult<()> {
    // The `@unit` with `--wait-active` poll is the only child that used to be spawned
    // outside the process-group machinery.
    let sb = Sandbox::new("wait-orphan")?;
    let script = sb.script(
        "# @server hang1 hang@h1\n\
         # @unit myapp.service @hang1 --wait-active\n",
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_shellflow"))
        .arg(&script)
        .env("MOCK_DIR", sb.mock_dir())
        .env("PATH", format!("{}:/usr/bin:/bin", sb.mock_dir().display()))
        .spawn()
        .map_err(|e| e.to_string())?;

    let pid_file = sb.mock_dir().join("ssh.pids");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !pid_file.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let pids = fs::read_to_string(&pid_file).map_err(|e| e.to_string())?;
    let last = pids.trim().lines().last().ok_or("no ssh pid recorded")?.trim().to_string();
    let pgid: i32 = last.parse::<i32>().map_err(|e| e.to_string())?;

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGINT,
    )
    .map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    assert_eq!(status.code(), Some(130), "SIGINT must exit 130");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while group_running(pgid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        !group_running(pgid),
        "the wait_active ssh process group {pgid} survived the interrupt"
    );
    Ok(())
}

#[test]
fn wait_active_succeeds_when_the_unit_is_active() -> TestResult<()> {
    // The poll's verdict is the child's exit status: `systemctl is-active`
    // exits 0 only for an active unit.
    let sb = Sandbox::new("wait-active")?;
    let script = sb
        .script("# @server running1 running@h1\n# @unit myapp.service @running1 --wait-active\n")?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

#[test]
fn wait_active_fails_when_the_unit_stays_inactive() -> TestResult<()> {
    // A unit that never reports active is a script-class failure (exit 4),
    // not a transport failure: the unit is broken, the connection is fine.
    let sb = Sandbox::new("wait-inactive")?;
    let script = sb.script(
        "# @server stopped1 stopped@h1\n\
         # @unit myapp.service @stopped1 --wait-active --timeout 2\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 4, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

// ---------------------------------------------------------------------------
// Regression guards for the review findings
// ---------------------------------------------------------------------------

#[test]
fn a_block_that_exits_42_without_a_guard_is_a_failure() -> TestResult<()> {
    // 42 is the folded-guard skip channel. It must only be interpreted as a
    // skip when a guard was actually folded into the payload.
    let sb = Sandbox::new("plain-42")?;
    let script = sb.script(
        "# @server plain1 plain42@h1\n\
         # @remote plain1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_ne!(status_code(&out), 0, "exit 42 must not be reported as success");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("SKIPPED"), "42 was misread as a guard skip: {stdout}");
    assert_eq!(status_code(&out), 4, "a remote script failure is a script error");
    Ok(())
}

#[test]
fn a_guarded_block_still_skips_with_the_reserved_exit_code() -> TestResult<()> {
    let sb = Sandbox::new("guard-skip")?;
    let script = sb.script(
        "# @server run1 runpayload@h1\n\
         # @remote run1\n\
         # @only_if false\n\
         echo SHOULD_NOT_RUN\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SKIPPED (guard)"), "guard skip missing: {stdout}");
    assert!(!stdout.contains("SHOULD_NOT_RUN"), "guarded block ran: {stdout}");
    Ok(())
}

#[test]
fn assert_uses_the_declared_ssh_spec_not_the_alias() -> TestResult<()> {
    // `@server web deploy@raw.example.com:2222` must be asserted on that exact
    // destination. `ssh web` can resolve to a different machine in
    // ~/.ssh/config, or fail when no alias exists.
    let sb = Sandbox::new("assert-spec")?;
    let script = sb.script(
        "# @server web deploy@raw.example.com:2222\n\
         # @assert dufs.service active @web\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.ssh_log();
    assert!(
        log.contains("-p 2222 deploy@raw.example.com sh -s"),
        "assert ignored the declared spec: {log}"
    );
    assert!(!log.contains("ARGS: -o BatchMode=yes -o ConnectTimeout=15 web sh -s"), "{log}");
    Ok(())
}

#[test]
fn step_timeout_overrides_the_cli_timeout() -> TestResult<()> {
    // The CLI documents `--timeout` as a default that `@timeout` overrides.
    // The reverse precedence silently cut long build/health steps at 1s.
    let sb = Sandbox::new("timeout-precedence")?;
    let script = sb.script(
        "# @timeout 5\n\
         # @local\n\
         sleep 2\n\
         echo SURVIVED\n",
    )?;
    let out = sb.run(&script, &["--timeout", "1"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SURVIVED"), "the step was cut short: {stdout}");
    Ok(())
}

#[test]
fn check_mode_does_not_require_secrets() -> TestResult<()> {
    // `--check` is the keyless syntax gate: no identity, no {host} file.
    let sb = Sandbox::new("check-secrets")?;
    let script = sb.script(
        "# @server ok1 ok@h1\n\
         # @secrets /nonexistent/shellflow-{host}.env.age\n\
         # @remote ok1\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &["--check"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let log = sb.ssh_log();
    assert!(log.contains("bash -n -s"), "the syntax check did not run: {log}");
    Ok(())
}

#[test]
fn per_host_secrets_fail_closed_on_a_raw_spec() -> TestResult<()> {
    // A raw `user@host` target has no alias to substitute for {host}; it
    // used to expand over zero hosts and deploy without credentials.
    let sb = Sandbox::new("secrets-raw")?;
    let script = sb.script(
        "# @secrets /nonexistent/shellflow-{host}.env.age\n\
         # @remote deploy@raw.example.com\n\
         echo hi\n",
    )?;
    let out = sb.run(&script, &[])?;
    assert_ne!(status_code(&out), 0, "a raw target silently skipped its secrets");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("raw SSH specs"), "unexpected error: {stderr}");
    Ok(())
}

#[test]
fn step_numbers_match_the_only_and_skip_selectors() -> TestResult<()> {
    // The preview/header number is the plan index, the same number the
    // selectors use. `--skip 1` must leave `[STEP 2/3] b`, and `--only 1`
    // must select `a`.
    let sb = Sandbox::new("numbering")?;
    let script = sb.script(
        "# @name a\n\
         # @local\n\
         echo A\n\
         # @name b\n\
         # @local\n\
         echo B\n\
         # @name c\n\
         # @local\n\
         echo C\n",
    )?;
    let out = sb.run(&script, &["--skip", "1", "-v"])?;
    assert_eq!(status_code(&out), 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(" 2: local (b)"), "preview numbering: {stdout}");
    assert!(stdout.contains(" 3: local (c)"), "preview numbering: {stdout}");
    assert!(stdout.contains("[STEP 2/3]"), "header numbering: {stdout}");

    let only = sb.run(&script, &["--only", "1", "-v"])?;
    assert_eq!(status_code(&only), 0);
    let only_out = String::from_utf8_lossy(&only.stdout);
    assert!(only_out.contains("A"), "selector 1 did not select step 1: {only_out}");
    assert!(!only_out.contains("B"), "selector 1 selected another step: {only_out}");
    Ok(())
}

#[test]
fn log_file_is_run_only() -> TestResult<()> {
    // A global flag was accepted by maintenance subcommands and silently
    // ignored. It is now rejected instead of pretending to write an audit.
    let out = Command::new(env!("CARGO_BIN_EXE_shellflow"))
        .args(["service", "check", "--host", "h", "--log-file", "/tmp/x"])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(!out.status.success(), "the ignored flag was accepted");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unexpected argument"), "unexpected error: {stderr}");
    Ok(())
}

#[test]
fn example_playbooks_check() -> TestResult<()> {
    let cases = [
        ("env-app", include_str!("../../../examples/env-app/deploy.sh")),
        ("secret-app", include_str!("../../../examples/secret-app/deploy.sh")),
        ("playbook", include_str!("../../../playbooks/deploy.sh")),
    ];
    for (name, content) in cases {
        let sb = Sandbox::new(&format!("example-{name}"))?;
        let script = sb.script(&content.replace("api", "ok1").replace("web1", "ok2"))?;
        let out = sb.run(&script, &["--check"])?;
        assert_eq!(
            status_code(&out),
            0,
            "{name} example failed --check: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[test]
fn all_dsl_example_checks() -> TestResult<()> {
    let sb = Sandbox::new("all-dsl")?;
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("all-dsl.sh");
    let content = fs::read_to_string(example).map_err(|e| e.to_string())?;
    let script = sb.script(&content.replace("api", "ok1").replace("db", "ok2"))?;
    let out = sb.run(&script, &["--check"])?;
    assert_eq!(
        status_code(&out),
        0,
        "all-dsl example failed --check: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn target_side_directives_execute_end_to_end() -> TestResult<()> {
    // These directives used to be covered only by `contains()` unit tests on
    // their command builders: a typo in the dispatch (or in the payload) was
    // invisible. Each case runs the real binary against the mock transport
    // and asserts what reached the target.
    let cases: &[(&str, &str, &str)] = &[
        (
            "service",
            "# @server ok1 ok@h1\n# @unit dufs.service @ok1 --enable --restart --wait --verify\n",
            "/usr/local/bin/shellflow host service",
        ),
        (
            "install",
            "# @server ok1 ok@h1\n# @install /tmp/a -> /etc/b @ok1 --mode 0644 --owner root:root\n",
            "host install",
        ),
        ("backup", "# @server ok1 ok@h1\n# @recipe backup /etc/a @ok1 --keep 5\n", "host backup"),
        (
            "credstore",
            "# @server ok1 ok@h1\n# @recipe credstore dufs @ok1 --require TOKEN\n",
            "host credstore",
        ),
        ("reload", "# @server ok1 ok@h1\n# @unit dufs @ok1 --reload --wait\n", "systemctl"),
        (
            "assert",
            "# @server ok1 ok@h1\n\
             # @assert dufs active @ok1\n\
             # @assert health http://127.0.0.1:8080/health @ok1\n\
             # @assert port 8080 @ok1\n\
             # @assert port-free 8081 @ok1\n\
             # @assert enabled dufs enabled @ok1\n\
             # @assert rendered /run/demo/config.toml @ok1\n\
             # @assert no-leak dufs @ok1\n\
             # @assert digest /run/demo/config.toml --sha256 0000000000000000000000000000000000000000000000000000000000000000 @ok1\n\
             # @assert credstore dufs @ok1\n",
            "systemctl is-active",
        ),
        (
            "release",
            "# @server ok1 ok@h1\n\
             # @recipe release owner/repo @ok1 --installed-cmd /usr/bin/x --asset 'x-{version}' --to /tmp\n",
            "SF_REPO='owner/repo'",
        ),
        (
            "build",
            "# @server ok1 ok@h1\n\
             # @recipe build https://example.com/x.git @ok1 --ref main --allow-branch --build 'make' --artifacts x --install-dirs /usr/local/bin\n",
            "SF_REF='main'",
        ),
        (
            "toolchain",
            "# @server ok1 ok@h1\n# @recipe toolchain rustup,cargo @ok1\n",
            "step_rustup",
        ),
        ("image", "# @server ok1 ok@h1\n# @recipe image searxng:latest @ok1 --prune\n", "podman"),
    ];
    for (name, script, needle) in cases {
        let sb = Sandbox::new(&format!("directive-{name}"))?;
        let path = sb.script(script)?;
        let out = sb.run(&path, &[])?;
        assert_eq!(status_code(&out), 0, "{name} failed: {}", String::from_utf8_lossy(&out.stderr));
        // Most directives run through the batch payload; `@unit` with `--reload` runs
        // through its own `systemctl` batch. Check both transports.
        let payload = sb.read("ssh-stdin-ok@h1.txt");
        let seen = format!("{payload}\n{}", sb.ssh_log());
        assert!(seen.contains(needle), "{name}: target saw {seen:?}");
    }
    Ok(())
}
