#!/usr/bin/env bash
set -euo pipefail

# Deploy the MCP HTTP service to Railway. The Dockerfile needs the repo root as
# context (it builds the @zentity/sdk workspace package), so this stages only
# the files it copies and uploads them with railway.toml at the root.
#
# Usage: ./apps/mcp/scripts/deploy-to-railway.sh [--detach]

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
STAGE_DIR="${TMPDIR:-/tmp}/zentity-railway-deploy-mcp"
PROJECT_ID="a86ddee5-5f77-4b8c-aad3-6100e3b7575e"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/apps" "$STAGE_DIR/packages"
cd "$REPO_ROOT"

rsync -a --exclude='node_modules' --exclude='dist' --exclude='.env*' --exclude='__tests__' \
  apps/mcp "$STAGE_DIR/apps/"
rsync -a --exclude='node_modules' --exclude='dist' packages/sdk "$STAGE_DIR/packages/"
mkdir -p "$STAGE_DIR/apps/web"
cp -R apps/web/patches "$STAGE_DIR/apps/web/"
cp package.json pnpm-lock.yaml pnpm-workspace.yaml "$STAGE_DIR/"
cp apps/mcp/railway.toml "$STAGE_DIR/railway.toml"

cd "$STAGE_DIR"
railway up \
  --project "$PROJECT_ID" \
  --environment production \
  --service mcp \
  --message "deploy from $(git -C "$REPO_ROOT" rev-parse --short HEAD)" \
  ${1:-}
