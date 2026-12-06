#!/usr/bin/env bash
set -euo pipefail

vendor_dir="$(cd "$(dirname "$0")/../vendor" && pwd)"
repo="${1:?Pass a clean checkout of the Better Auth fork revision in vendor/README.md}"
expected_revision="8a39edcec334b6e52505a6bf279f5b7b23e43836"

cd "$repo"
if [[ "$(git rev-parse HEAD)" != "$expected_revision" || -n "$(git status --porcelain)" ]]; then
  echo "Expected a clean Better Auth checkout at $expected_revision" >&2
  exit 1
fi

plugins=(first-party-apps haip oidc4vci oidc4vp)
filters=()
for plugin in "${plugins[@]}"; do
  filters+=("--filter=@better-auth/$plugin")
done

pnpm install --frozen-lockfile
pnpm exec turbo build "${filters[@]}"
archives="$(mktemp -d)"
trap 'rm -rf "$archives"' EXIT
for plugin in "${plugins[@]}"; do
  pnpm --filter "@better-auth/$plugin" pack --pack-destination "$archives"
done
cp "$archives"/*.tgz "$vendor_dir/"
(cd "$vendor_dir" && sha256sum better-auth-*.tgz)
