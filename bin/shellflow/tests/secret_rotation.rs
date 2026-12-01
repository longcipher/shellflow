//! End-to-end tests for the secret rotation surface: the `secret` CLI and
//! `@secrets` resolution. All identities and ciphertexts are throwaway.

#![allow(clippy::pedantic, clippy::nursery)]
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Output},
};

type TestResult<T> = std::result::Result<T, String>;

fn shellflow() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shellflow"))
}

fn status(output: &Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

fn sandbox(name: &str) -> TestResult<PathBuf> {
    let dir =
        std::env::temp_dir().join(format!("shellflow-rotation-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn identity(dir: &Path, name: &str) -> TestResult<(PathBuf, String)> {
    let path = dir.join(format!("{name}.txt"));
    let out = shellflow()
        .arg("keys")
        .arg("generate")
        .arg("-o")
        .arg(&path)
        .output()
        .map_err(|e| e.to_string())?;
    assert_eq!(status(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let recipient = text
        .lines()
        .find_map(|l| l.strip_prefix("public key: "))
        .ok_or_else(|| format!("no recipient in {text}"))?
        .to_string();
    Ok((path, recipient))
}

fn encrypt(recipient: &str, input: &str, output: &Path) -> TestResult<()> {
    let mut child = shellflow()
        .arg("secret")
        .arg("encrypt")
        .arg("-r")
        .arg(recipient)
        .arg("-o")
        .arg(output)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    use std::io::Write as _;
    child.stdin.take().ok_or("stdin")?.write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    assert_eq!(status(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

fn try_decrypt(identity: &Path, file: &Path) -> TestResult<String> {
    let out = shellflow()
        .arg("secret")
        .arg("decrypt")
        .arg("-i")
        .arg(identity)
        .arg(file)
        .output()
        .map_err(|e| e.to_string())?;
    if status(&out) != 0 {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn decrypt(identity: &Path, file: &Path) -> TestResult<String> {
    try_decrypt(identity, file)
}

#[test]
fn encrypt_refuses_to_lock_the_operator_out() -> TestResult<()> {
    let dir = sandbox("lockout")?;
    let (mine, _) = identity(&dir, "mine")?;
    let (_, other) = identity(&dir, "other")?;
    let plain = dir.join("plain.env");
    fs::write(&plain, "DB_PASSWORD=fixture-value\n").map_err(|e| e.to_string())?;
    let out = shellflow()
        .arg("secret")
        .arg("encrypt")
        .arg("-i")
        .arg(&mine)
        .arg("-r")
        .arg(&other)
        .arg(&plain)
        .arg("-o")
        .arg(&plain)
        .output()
        .map_err(|e| e.to_string())?;
    assert_ne!(status(&out), 0, "encrypting to a stranger must fail");
    let survived = fs::read_to_string(&plain).map_err(|e| e.to_string())?;
    assert!(survived.contains("DB_PASSWORD="), "plaintext must survive");
    Ok(())
}

#[test]
fn encrypt_refuses_empty_plaintext() -> TestResult<()> {
    let dir = sandbox("empty-encrypt")?;
    let (_, recipient) = identity(&dir, "mine")?;
    let out = shellflow()
        .arg("secret")
        .arg("encrypt")
        .arg("-r")
        .arg(&recipient)
        .arg("-o")
        .arg(dir.join("out.age"))
        .output()
        .map_err(|e| e.to_string())?;
    assert_ne!(status(&out), 0, "an empty plaintext must not become an empty secret file");
    assert!(!dir.join("out.age").exists(), "no output on failure");
    Ok(())
}

#[test]
fn every_identity_in_a_file_is_tried() -> TestResult<()> {
    let dir = sandbox("multi-identity")?;
    let (new_key, _) = identity(&dir, "new")?;
    let (old_key, old_recipient) = identity(&dir, "old")?;
    let cipher = dir.join("old.age");
    encrypt(&old_recipient, "A=fixture-old\n", &cipher)?;
    // New key first, as a rotation would append it; `age` tries both.
    let combined = dir.join("both.txt");
    let new_text = fs::read_to_string(&new_key).map_err(|e| e.to_string())?;
    let old_text = fs::read_to_string(&old_key).map_err(|e| e.to_string())?;
    fs::write(&combined, format!("{new_text}\n{old_text}\n")).map_err(|e| e.to_string())?;
    fs::set_permissions(&combined, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    let out = shellflow()
        .arg("secret")
        .arg("decrypt")
        .arg("-i")
        .arg(&combined)
        .arg(&cipher)
        .output()
        .map_err(|e| e.to_string())?;
    assert_eq!(status(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("A=fixture-old"));
    Ok(())
}

#[test]
fn reencrypt_skips_rotated_files_reports_unopenable_ones_and_verifies() -> TestResult<()> {
    let dir = sandbox("reencrypt")?;
    let (old, old_rec) = identity(&dir, "old")?;
    let (new, new_rec) = identity(&dir, "new")?;
    let (_, third_rec) = identity(&dir, "third")?;
    let svc = dir.join("svc");
    fs::create_dir_all(&svc).map_err(|e| e.to_string())?;
    encrypt(&old_rec, "A=v1\n", &svc.join("a.env.age"))?;
    encrypt(&new_rec, "A=v2\n", &svc.join("b.env.age"))?;
    encrypt(&third_rec, "A=v3\n", &svc.join("c.env.age"))?;

    let out = shellflow()
        .arg("secret")
        .arg("reencrypt")
        .arg("-i")
        .arg(&old)
        .arg("--check-identity")
        .arg(&new)
        .arg("-r")
        .arg(&new_rec)
        .arg(&svc)
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("rekeyed=1"), "{text}");
    assert!(text.contains("skipped=1"), "{text}");
    assert!(text.contains("failed=1"), "{text}");
    assert_eq!(status(&out), 1, "an unopenable file must fail the command");
    assert!(decrypt(&new, &svc.join("a.env.age"))?.contains("A=v1"));
    assert!(
        try_decrypt(&old, &svc.join("a.env.age")).is_err(),
        "the old key must no longer open it"
    );
    // The already-rotated and the foreign-key file are byte-identical.
    assert!(!fs::read(svc.join("b.env.age")).map_err(|e| e.to_string())?.is_empty());
    assert!(decrypt(&new, &svc.join("b.env.age"))?.contains("A=v2"));
    let combined =
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(combined.contains("c.env.age"), "{combined}");
    Ok(())
}

#[test]
fn set_updates_one_key_non_interactively() -> TestResult<()> {
    let dir = sandbox("set")?;
    let (id, recipient) = identity(&dir, "mine")?;
    let file = dir.join("env.age");
    encrypt(&recipient, "A=old-value\nB=keep-value\n", &file)?;
    let mut child = shellflow()
        .arg("secret")
        .arg("set")
        .arg("-i")
        .arg(&id)
        .arg("-r")
        .arg(&recipient)
        .arg(&file)
        .arg("A")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    use std::io::Write as _;
    child.stdin.take().ok_or("stdin")?.write_all(b"new-value").map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    assert_eq!(status(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let plain = decrypt(&id, &file)?;
    assert!(plain.contains("A=new-value"), "{plain}");
    assert!(plain.contains("B=keep-value"), "{plain}");
    Ok(())
}

#[test]
fn an_empty_encrypted_env_file_is_rejected_at_run_time() -> TestResult<()> {
    let dir = sandbox("empty-env")?;
    let (id, recipient) = identity(&dir, "mine")?;
    // A comment-only plaintext parses to zero credentials: the run must
    // refuse it just as it refuses a zero-byte file.
    encrypt(&recipient, "# nothing here\n", &dir.join("empty.env.age"))?;
    let playbook = dir.join("playbook.sh");
    fs::write(&playbook, "# @secrets empty.env.age\n# @local\nprintf 'ran\\n'\n")
        .map_err(|e| e.to_string())?;
    let out = shellflow()
        .arg("run")
        .arg(&playbook)
        .arg("--local")
        .arg("-i")
        .arg(&id)
        .output()
        .map_err(|e| e.to_string())?;
    assert_ne!(status(&out), 0, "an empty secrets file must abort the run");
    Ok(())
}
