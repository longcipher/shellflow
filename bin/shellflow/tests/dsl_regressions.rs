//! Small DSL regressions that used to fail silently or corrupt a payload.

#![allow(clippy::pedantic, clippy::nursery)]
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

type TestResult<T> = std::result::Result<T, String>;

fn shellflow() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shellflow"))
}

fn sandbox(name: &str) -> TestResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!("shellflow-dsl-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn mock_env(dir: &Path) -> TestResult<Vec<(String, String)>> {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("mockbin");
    let bin = dir.join("mockbin");
    fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
    for name in ["ssh", "rsync", "scp"] {
        fs::copy(source.join(name), bin.join(name)).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(dir.join("mock")).map_err(|e| e.to_string())?;
    Ok(vec![
        ("MOCK_DIR".to_string(), dir.join("mock").display().to_string()),
        ("PATH".to_string(), format!("{}:/usr/bin:/bin", bin.display())),
    ])
}

#[test]
fn a_guard_with_a_trailing_comment_still_runs_the_block() -> TestResult<()> {
    let dir = sandbox("guard-comment")?;
    let env = mock_env(&dir)?;
    let pb = dir.join("pb.sh");
    fs::write(
        &pb,
        "# @server h-runpayload runpayload@127.0.0.1\n\n# @remote h-runpayload\n\
         # @only_if test -f /etc/hosts # only prod\necho GUARD_RAN\n",
    )
    .map_err(|e| e.to_string())?;
    let mut cmd = shellflow();
    cmd.arg("run").arg(&pb).arg("--no-color");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("GUARD_RAN") && out.status.success(),
        "the guard payload must parse and run: {text} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn a_huge_timeout_is_rejected_instead_of_panicking() -> TestResult<()> {
    let dir = sandbox("huge-timeout")?;
    let pb = dir.join("pb.sh");
    fs::write(&pb, "# @local\n# @timeout 10000000000000000000\necho hi\n")
        .map_err(|e| e.to_string())?;
    let out = shellflow().arg("run").arg(&pb).arg("--local").output().map_err(|e| e.to_string())?;
    let text =
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!out.status.success(), "a huge timeout must not run: {text}");
    assert!(!text.contains("panicked"), "no runtime panic allowed: {text}");
    Ok(())
}

#[test]
fn a_quoted_copy_source_with_spaces_is_copied() -> TestResult<()> {
    let dir = sandbox("copy-spaces")?;
    fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    fs::write(dir.join("src").join("my file.txt"), "payload\n").map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("dst")).map_err(|e| e.to_string())?;
    let pb = dir.join("pb.sh");
    fs::write(
        &pb,
        format!(
            "# @server web web@127.0.0.1\n# @copy 'src/my file.txt' -> {}/dst @web\n",
            dir.display()
        ),
    )
    .map_err(|e| e.to_string())?;
    let mut cmd = shellflow();
    cmd.arg("run").arg(&pb).arg("--local").arg("--no-color").current_dir(&dir);
    let out = cmd.output().map_err(|e| e.to_string())?;
    assert!(
        dir.join("dst").join("my file.txt").exists(),
        "the source quotes must be stripped: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn check_mode_does_not_send_literal_env_values_to_the_target() -> TestResult<()> {
    let dir = sandbox("check-env")?;
    let env = mock_env(&dir)?;
    let pb = dir.join("pb.sh");
    fs::write(
        &pb,
        "# @server h-ok ok@127.0.0.1\n\n# @remote h-ok\n# @env API_TOKEN=fixture-token-zq8\necho \"$API_TOKEN\"\n",
    )
    .map_err(|e| e.to_string())?;
    let mut cmd = shellflow();
    cmd.arg("run").arg(&pb).arg("--check").arg("--no-color");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for entry in fs::read_dir(dir.join("mock")).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.file_name().is_none_or(|n| !n.to_string_lossy().starts_with("ssh-stdin-")) {
            continue;
        }
        let payload = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        assert!(
            !payload.contains("fixture-token-zq8"),
            "check payload leaked the value: {payload}"
        );
        assert!(!payload.contains("export "), "check payload need not carry env: {payload}");
    }
    Ok(())
}
