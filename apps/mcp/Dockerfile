# syntax=docker/dockerfile:1
# MCP HTTP transport for remote MCP hosts. Built with the repo root as context,
# because it depends on the @zentity/sdk workspace package.

FROM node:26-slim@sha256:e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc AS base
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
ENV CI=true
# Node 25+ no longer bundles corepack; it activates the pnpm version pinned in packageManager.
RUN npm install --global corepack@0.36.0 && corepack enable
WORKDIR /repo
COPY --link package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY --link apps/mcp/package.json ./apps/mcp/package.json
COPY --link packages/sdk/package.json ./packages/sdk/package.json
# pnpm-workspace.yaml's patchedDependencies point here, and install checks them.
COPY --link apps/web/patches ./apps/web/patches

FROM base AS builder
RUN pnpm --filter @zentity/mcp-server... install --frozen-lockfile
COPY --link apps/mcp ./apps/mcp
COPY --link packages/sdk ./packages/sdk
RUN pnpm --filter @zentity/mcp-server build

FROM base AS prod-deps
RUN pnpm --filter @zentity/mcp-server... install --frozen-lockfile --prod

FROM node:26-slim@sha256:e6bedef217677b276c591795e169840edd9096dbf13f29df8ef8d1856b8820bc AS runner
ENV NODE_ENV=production
COPY --link --from=prod-deps --chown=1000:1000 /repo /repo
COPY --link --from=builder --chown=1000:1000 /repo/packages/sdk/dist /repo/packages/sdk/dist
COPY --link --from=builder --chown=1000:1000 /repo/packages/sdk/package.json /repo/packages/sdk/package.json
COPY --link --from=builder --chown=1000:1000 /repo/apps/mcp/dist /repo/apps/mcp/dist
WORKDIR /repo/apps/mcp
USER 1000

EXPOSE 3300
CMD ["sh", "-c", "exec node dist/index.js --transport http --port \"${PORT:-3300}\""]
