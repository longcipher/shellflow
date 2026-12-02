#!/usr/bin/env shellflow

# shellflow playbook: deploy the env-app example to api.
#
# Example of the **plain env** workflow: no age encryption, no systemd
# credentials, no target-side helper. Configuration ships as plaintext env
# values (`@env` in this playbook → written to a 0600 EnvironmentFile on the
# target). Simple, but the values are readable by root on the target disk —
# that web1-off is the point of the example. See examples/secret-app for the
# encrypted equivalent of the same shape.
#
# Files (this directory):
#   src/, Cargo.toml     the app (reads APP_GREETING / APP_TOKEN)
#   env-app.service      systemd unit (EnvironmentFile= plaintext)
#   deploy.sh            this playbook
#
# Usage (from the repository root):
#   shellflow -k examples/env-app/deploy.sh
#   shellflow --dry-run --diff examples/env-app/deploy.sh
#   shellflow examples/env-app/deploy.sh

# @server api       api

# The staging directory lives on the target and is removed on every exit path
# (success, failure, Ctrl-C). Nothing is left in /tmp on either machine.
# @workdir

# === Plain configuration (plaintext by design — do NOT put real secrets here;
#     use the secret-app workflow for anything sensitive) ===
# @env APP_GREETING=hello-from-shellflow
# @env APP_TOKEN=demo-token-not-real-0001

# === 1. Local: build the release binary ===
# @name build
# @local
set -eu
echo "==> Building env-app (release, x86_64-linux)..."
cargo zigbuild --release -p env-app --target x86_64-unknown-linux-gnu 2>&1
echo "==> Build complete: $(ls -lh target/x86_64-unknown-linux-gnu/release/env-app | awk '{print $5}')"

# === 2. Copy: ship the binary + unit into the managed target workdir ===
# @name ship-artifacts
# @copy target/x86_64-unknown-linux-gnu/release/env-app -> $WORKDIR/env-app @api
# @copy examples/env-app/env-app.service -> $WORKDIR/env-app.service @api

# === 3. Remote: build the plaintext env file ===
# @name env-file
# @remote api
# @timeout 120
set -eu
echo "==> Preparing env file on $(hostname)..."
# The managed workdir is private to this run; `umask 077` keeps the file
# owner-only from the moment it is created (the installer tightens it too).
umask 077
: > "$WORKDIR/env-app.env"
for key in APP_GREETING APP_TOKEN; do
  val=$(printenv "$key")
  [ -n "$val" ] || { echo "!! ${key} is empty, aborting" >&2; exit 1; }
  printf '%s=%s\n' "$key" "$val" >> "$WORKDIR/env-app.env"
done

# === 4. Atomic installs (the runner owns temp+rename and modes) ===
# @install $WORKDIR/env-app -> /opt/env-app/bin/env-app @api --mode 0755 --dir-mode 0755
# @install $WORKDIR/env-app.service -> /etc/systemd/system/env-app.service @api --mode 0644 --dir-mode 0755
# @install $WORKDIR/env-app.env -> /etc/env-app/env-app.env @api --mode 0600 --dir-mode 0700

# === 5. Lifecycle + assertion ===
# @unit env-app.service @api --enable --restart --wait --verify
# @assert env-app.service active @api

# === 6. Remote: verify output (the workdir is removed when the run ends) ===
# @name verify
# @remote api
set -eu
echo "==> last run output (values masked by the app itself):"
sudo journalctl -u env-app.service --no-pager -n 8
echo "==> verify complete"
