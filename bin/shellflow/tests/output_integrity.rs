//! Regression tests for streamed output and the audit log.
//! A single invalid byte or a short `@env` literal used to corrupt or drop
//! everything a step printed, including the `--log-file` record.

#![allow(clippy::pedantic, clippy::nursery)]
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::{fs, path::PathBuf, process::Command};

type TestResult<T> = std::result::Result<T, String>;

fn shellflow() -> Command {
    Command::new(env!("CARGO_BIN_EXE_shellflow"))
}

fn sandbox(name: &str) -> TestResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!("shellflow-output-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

#[test]
fn one_invalid_byte_does_not_drop_the_rest_of_the_step() -> TestResult<()> {
    let dir = sandbox("invalid-utf8")?;
    let pb = dir.join("pb.sh");
    fs::write(
        &pb,
        b"# @local\nprintf '\\377\\n'\necho AFTER_BINARY\nseq 1 200000\necho REACHED_END\n",
    )
    .map_err(|e| e.to_string())?;
    let log = dir.join("audit.log");
    let out = shellflow()
        .arg("run")
        .arg(&pb)
        .arg("--local")
        .arg("--no-color")
        .arg("--log-file")
        .arg(&log)
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("AFTER_BINARY"), "output after the bad byte was dropped: {text}");
    assert!(text.contains("REACHED_END"), "the step did not reach its end: {text}");
    let audit = fs::read_to_string(&log).map_err(|e| e.to_string())?;
    assert!(audit.contains("AFTER_BINARY"), "the audit log lost the line: {audit}");
    Ok(())
}

#[test]
fn short_env_literal_masks_only_its_keyed_form() -> TestResult<()> {
    let dir = sandbox("short-mask")?;
    let pb = dir.join("pb.sh");
    fs::write(&pb, "# @env V=1\n# @local\necho 'step1 done; port 8080 v1'\necho \"V=$V\"\n")
        .map_err(|e| e.to_string())?;
    let out = shellflow()
        .arg("run")
        .arg(&pb)
        .arg("--local")
        .arg("--no-color")
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("step1 done"), "a 1-character value shredded output: {text}");
    assert!(text.contains("[STEP 1/1]"), "step headers must stay readable: {text}");
    assert!(text.contains("port 8080 v1"), "an unrelated token was rewritten: {text}");
    assert!(text.contains("V=***"), "the keyed form must still be redacted: {text}");
    Ok(())
}

#[test]
fn verbose_tracing_stays_on_for_public_exports() -> TestResult<()> {
    let dir = sandbox("vvv-public-export")?;
    let pb = dir.join("pb.sh");
    fs::write(&pb, "# @local\nV=1.2.3\n# @export V --public\n# @local\necho \"v[$V]\"\n")
        .map_err(|e| e.to_string())?;
    let out = shellflow()
        .arg("run")
        .arg(&pb)
        .arg("--local")
        .arg("-vvv")
        .arg("--no-color")
        .output()
        .map_err(|e| e.to_string())?;
    let combined =
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(
        combined.contains("+ echo"),
        "an explicit --public export must keep the trace: {combined}"
    );
    Ok(())
}

#[test]
fn verbose_tracing_does_not_write_a_derived_export_value_in_clear() -> TestResult<()> {
    let dir = sandbox("vvv-export")?;
    let pb = dir.join("pb.sh");
    // The literal in the playbook is base64; the derived value is different,
    // so a leak can only come from the runtime trace.
    fs::write(
        &pb,
        "# @local\nT=$(printf '%s' 'YjJ4OWh2MWs0Nw==' | base64 -d)\n# @export T\n# @local\necho \"[$T]\"\n",
    )
    .map_err(|e| e.to_string())?;
    let log = dir.join("audit.log");
    let out = shellflow()
        .arg("run")
        .arg(&pb)
        .arg("--local")
        .arg("-vvv")
        .arg("--no-color")
        .arg("--log-file")
        .arg(&log)
        .output()
        .map_err(|e| e.to_string())?;
    let combined = format!(
        "{}{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        fs::read_to_string(&log).map_err(|e| e.to_string())?
    );
    assert!(!combined.contains("b2x9hv1k47"), "the derived value leaked: {combined}");
    Ok(())
}
