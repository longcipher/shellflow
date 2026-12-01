#!/usr/bin/env shellflow

# Reference playbook: every current DSL directive in one place.
#
# This file is documentation and a parser/E2E fixture. It is not meant to run
# against a real fleet unchanged: the unit, paths, repository, and digest are
# placeholders. Validate it with:
#
#   shellflow --check examples/all-dsl.sh

# --- declaration and state ------------------------------------------------

# @server api api
# @server db db
# @group  all api,db
# @env    DEMO_FLAG=on
# @env    HOME
# @secrets services/demo/{host}.env.age --identity ~/.config/age/keys.txt
# @workdir --prefix demo

# --- local block, capture, transfer ---------------------------------------

# @name stamp
# @local
set -eu
VERSION="demo-$(date +%s)"
echo "local version: ${VERSION}"

# @export VERSION --public

# @name ship
# @copy ./README.md -> $WORKDIR/README.md @api

# @name facts
# @remote api
# @only_if true
# @timeout 10
set -eu
echo "version=${VERSION} flag=${DEMO_FLAG:?} home=${HOME:-unset}"

# --- target-side primitives ----------------------------------------------

# @name install
# @install $WORKDIR/README.md -> /tmp/demo-README.md @api --mode 0644

# @unit api-demo.service @api --wait-active
# @unit api-demo.service @api --reload --wait
# @unit api-demo.service @api --verify --enable --restart --wait --timeout 60

# --- assertions: unit and every kind -------------------------------------

# @assert api-demo.service active @api
# @assert health http://127.0.0.1:8080/health @api --expect 2xx
# @assert port 8080 @api
# @assert port-free 8081 @api
# @assert enabled api-demo.service enabled @api
# @assert rendered /run/demo/config.toml @api
# @assert no-leak api-demo.service @api --lines 50
# @assert digest /run/demo/config.toml --sha256 0000000000000000000000000000000000000000000000000000000000000000 @api
# @assert credstore api-demo @api

# --- recipes: every built-in high-level workflow -------------------------

# @recipe toolchain rustup,uv @api
# @recipe image demo:latest @api --prune
# @recipe backup /etc/demo @api --keep 2 --seal
# @recipe credstore api-demo @api --require TOKEN
# @recipe helper @api
# @recipe release owner/repo @api --installed-cmd /usr/bin/demo --asset 'demo-{tag}' --to /tmp/demo-bin
# @recipe build https://github.com/owner/repo.git @api --ref abc123 --build 'cargo build --release' --artifacts target/release/demo --install-dirs /tmp/demo-bin
