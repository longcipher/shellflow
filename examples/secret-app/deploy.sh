#!/usr/bin/env shellflow

# shellflow playbook: deploy the secret-app example to api and web1.
#
# Example of the **encrypted** workflow: systemd host-key-bound credentials
# are exported as environment variables by `shellflow cred-env exec` (the
# same shellflow binary, installed once per host) before exec'ing the app. No
# application code changes and no per-service starter script.
#
# Files (this directory):
#   src/, Cargo.toml       the app (reads API_KEY / API_SECRET / DB_PASSWORD)
#   secret-app.service     systemd unit (ExecStart via the shared cred-env
#                          helper — no per-service starter script)
#   deploy.sh              this playbook
#
# Workflow:
#   1. Build the app binary + the shellflow helper (static musl) locally.
#   2. Copy binaries + unit to a temp dir on each host.
#   3. Remote: install binaries + unit, seal the credential store
#      (cred-env credstore-install), enable + start, verify.
#
# Usage (from the repository root):
#   shellflow -k examples/secret-app/deploy.sh
#   shellflow --dry-run --diff examples/secret-app/deploy.sh
#   shellflow examples/secret-app/deploy.sh
#   shellflow -t web1 examples/secret-app/deploy.sh
#
# ★ The `@env KEY=value` literals below are DEMO values (masked in output) so
# the example runs without an identity file. For real deployments use
# `@secrets` with an age-encrypted env file — see SKILL.md §4.

# @server api       api
# @server web1     web1
# @group  all       api,web1

# === Demo secrets (masked by shellflow in output) ===
# Literal values are for DSL demonstration only — see the warning above.
# @env API_KEY=demo-api-key-not-real-0001
# @env API_SECRET=demo-api-secret-not-real-002
# @env DB_PASSWORD=demo-db-password-not-real-03

# === 1. Local: build release binaries and create temp dir ===
# @name build
# @local
set -eu
STAMP="secret-app-$(date +%s)"
echo "==> STAMP=${STAMP}"
WORKDIR="/tmp/${STAMP}"
mkdir -p "${WORKDIR}"
REPO_ROOT="$(pwd)"
echo "==> Building secret-app (release, x86_64-linux)..."
cargo zigbuild --release -p secret-app --target x86_64-unknown-linux-gnu 2>&1
cp target/x86_64-unknown-linux-gnu/release/secret-app "${WORKDIR}/"
cp examples/secret-app/secret-app.service "${WORKDIR}/"
echo "==> Build complete: $(ls -lh "${WORKDIR}/secret-app" | awk '{print $5}')"
# @export STAMP,WORKDIR

# === 2. Copy: ship binaries + unit to remote temp dir ===
# @name ship-artifacts
# @copy $WORKDIR/secret-app -> $WORKDIR/secret-app @all
# @copy $WORKDIR/secret-app.service -> $WORKDIR/secret-app.service @all

# === 3. Helper + atomic installs ===
# @recipe helper @all
# @install $WORKDIR/secret-app -> /opt/secret-app/bin/secret-app @all --mode 0755 --dir-mode 0755
# @install $WORKDIR/secret-app.service -> /etc/systemd/system/secret-app.service @all --mode 0644 --dir-mode 0755

# === 4. Remote: seal the per-service credential store ===
# @name secrets
# @remote all
# @timeout 120
set -eu
echo "==> Sealing credentials on $(hostname)..."
# Seal the per-service credential store with the helper (values travel on
# stdin, never argv; no shell involvement — bash/zsh login shell irrelevant).
# The unit loads them with
# LoadCredentialEncrypted=<KEY>:/etc/credstore.encrypted/secret-app/<KEY>.
# This example has no `@secrets` block, so the key list and value mapping that
# `@secrets` would normally provide are constructed here explicitly.
LT_SECRET_KEYS="API_KEY API_SECRET DB_PASSWORD" \
API_KEY="${API_KEY}" API_SECRET="${API_SECRET}" DB_PASSWORD="${DB_PASSWORD}" \
  /usr/local/bin/shellflow cred-env credstore-install secret-app

# === 5. Lifecycle + assertions ===
# @unit secret-app.service @all --enable --restart --wait --verify
# @assert secret-app.service active @all
# @assert credstore secret-app @all
# @assert no-leak secret-app.service @all --lines 50

# === 6. Remote: verify and clean staging files ===
# @name verify
# @remote all
set -eu
echo "==> credential store audit:"
sudo ls -l /etc/credstore.encrypted/secret-app/
echo "==> last run output (values masked by app design):"
sudo journalctl -u secret-app.service --no-pager -n 8
rm -f "${WORKDIR}/secret-app" "${WORKDIR}/secret-app.service"
echo "==> verify complete"
