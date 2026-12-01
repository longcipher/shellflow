//! The `@recipe image` step: pull container images and report digest drift.
//!
//! Pulls each image, compares the digest before and after, and reports which
//! images actually moved — the pull/compare/prune loop every container fleet
//! hand-writes, owned by the runner instead. The runtime is detected on the
//! target (`podman` first, then `docker`).

use crate::executor::quote;

/// The remote command for `@recipe image`.
pub(super) fn image_command(images: &[String], prune: bool) -> String {
    let list: Vec<String> = images.iter().map(|i| quote(i)).collect();
    let prune_step = if prune {
        "echo 'pruning dangling images'; $RT image prune -f 2>/dev/null || true; "
    } else {
        ""
    };
    format!(
        "if command -v podman >/dev/null 2>&1; then RT=podman; \
         elif command -v docker >/dev/null 2>&1; then RT=docker; \
         else echo 'no container runtime (podman, docker), skipping' >&2; exit 1; fi; \
         RESULTS=$(mktemp) || exit 1; \
         for img in {images}; do \
           old=$($RT image inspect --format '{{{{.Id}}}}' \"$img\" 2>/dev/null || true); \
           pull_log=$(mktemp) || {{ \
             printf 'FAIL\\t%s (pull log unavailable)\\n' \"$img\" >>\"$RESULTS\"; \
             continue; }}; \
           if $RT pull \"$img\" >\"$pull_log\" 2>&1; then pull_rc=0; else pull_rc=$?; fi; \
           if [ \"$pull_rc\" -ne 0 ]; then \
             tail -3 \"$pull_log\" 2>/dev/null || true; \
             printf 'FAIL\\t%s (pull failed)\\n' \"$img\" >>\"$RESULTS\"; \
             rm -f \"$pull_log\"; continue; fi; \
           tail -3 \"$pull_log\" 2>/dev/null || true; \
           rm -f \"$pull_log\"; \
           new=$($RT image inspect --format '{{{{.Id}}}}' \"$img\" 2>/dev/null || true); \
           if [ -z \"$new\" ]; then printf 'FAIL\\t%s (no digest after pull)\\n' \"$img\" >>\"$RESULTS\"; \
           elif [ -n \"$old\" ] && [ \"$old\" = \"$new\" ]; then \
             printf 'SAME\\t%s\\n' \"$img\" >>\"$RESULTS\"; \
           else printf 'MOVED\\t%s\\n' \"$img\" >>\"$RESULTS\"; fi; \
         done; \
         {prune}while IFS= read -r line || [ -n \"$line\" ]; do \
           [ -n \"$line\" ] || continue; \
           v=$(printf '%s' \"$line\" | cut -f1); n=$(printf '%s' \"$line\" | cut -f2); \
           printf '  %-5s %s\\n' \"$v\" \"$n\"; \
         done <\"$RESULTS\"; \
         if grep -q '^FAIL' \"$RESULTS\" 2>/dev/null; then rm -f \"$RESULTS\"; exit 1; fi; \
         rm -f \"$RESULTS\"",
        images = list.join(" "),
        prune = prune_step,
    )
}

#[cfg(test)]
mod tests {
    use super::image_command;

    #[test]
    fn image_pulls_and_compares_digests() {
        let cmd = image_command(&["searxng:latest".to_string()], false);
        assert!(cmd.contains("podman"), "{cmd}");
        assert!(cmd.contains("docker"), "{cmd}");
        assert!(cmd.contains("pull"), "{cmd}");
        assert!(cmd.contains("MOVED"), "{cmd}");
        assert!(cmd.contains("SAME"), "{cmd}");
        assert!(!cmd.contains("prune -f"), "{cmd}");
    }

    #[test]
    fn image_prunes_when_asked() {
        let cmd = image_command(&["a:1".to_string()], true);
        assert!(cmd.contains("prune -f"), "{cmd}");
    }

    #[test]
    fn image_fails_closed_on_pull_failure() {
        let cmd = image_command(&["a:1".to_string()], false);
        assert!(cmd.contains("pull failed"), "{cmd}");
        assert!(cmd.contains("exit 1"), "{cmd}");
    }

    #[test]
    fn image_names_are_quoted() {
        let cmd = image_command(&["a:1; evil".to_string()], false);
        assert!(cmd.contains("'a:1; evil'"), "{cmd}");
    }

    #[cfg(unix)]
    fn write_executable(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).expect("write stub");
        let mut perms = std::fs::metadata(path).expect("stub metadata").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).expect("chmod stub");
    }

    #[cfg(unix)]
    fn write_podman_stub(dir: &std::path::Path) {
        write_executable(
            &dir.join("podman"),
            "#!/bin/sh\n\
             case \"$1\" in\n\
               image) printf '%s\\n' 'sha256:same' ;;\n\
               pull) if [ \"${PULL_OK:-0}\" = 1 ]; then echo \"pulling $2\"; exit 0; \
             else echo 'registry error' >&2; exit 125; fi ;;\n\
               *) exit 0 ;;\n\
             esac\n",
        );
    }

    #[cfg(unix)]
    fn write_mktemp_stub(dir: &std::path::Path) {
        write_executable(
            &dir.join("mktemp"),
            "#!/bin/sh\n\
             n=$(cat \"$MKTEMP_DIR/count\" 2>/dev/null || echo 0)\n\
             n=$((n + 1))\n\
             printf '%s' \"$n\" >\"$MKTEMP_DIR/count\"\n\
             if [ \"$n\" -eq 1 ]; then out=\"$MKTEMP_DIR/results\"; \
             else out=\"$MKTEMP_DIR/pull.log\"; fi\n\
             : >\"$out\"\n\
             printf '%s\\n' \"$out\"\n",
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_pull_is_reported_as_fail() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_podman_stub(dir.path());
        let cmd = image_command(&["app:latest".to_string()], false);
        let path =
            format!("{}:{}", dir.path().display(), std::env::var("PATH").unwrap_or_default());
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("set -eu; {cmd}"))
            .env("PATH", path)
            .output()
            .expect("run generated image step");
        assert!(!output.status.success(), "a failed pull must fail the step: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("FAIL"), "the failed pull must be reported: {stdout}");
        assert!(stdout.contains("pull failed"), "the summary must name the failure: {stdout}");
        assert!(
            !stdout.contains("SAME"),
            "a failed pull must not be reported as unchanged: {stdout}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_pull_log_does_not_follow_a_predictable_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_mktemp_stub(dir.path());
        write_podman_stub(dir.path());
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "unchanged").expect("victim");
        std::os::unix::fs::symlink(&victim, dir.path().join("results.pull")).expect("symlink");
        let cmd = image_command(&["app:latest".to_string()], false);
        let path =
            format!("{}:{}", dir.path().display(), std::env::var("PATH").unwrap_or_default());
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("set -eu; {cmd}"))
            .env("PATH", path)
            .env("MKTEMP_DIR", dir.path())
            .env("PULL_OK", "1")
            .output()
            .expect("run generated image step");
        assert!(output.status.success(), "a successful pull must pass: {output:?}");
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim"),
            "unchanged",
            "the pull log must not follow the predictable symlink"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("pulling app:latest"), "successful pull output: {stdout}");
        assert!(stdout.contains("SAME"), "the digest comparison must run: {stdout}");
    }
}
