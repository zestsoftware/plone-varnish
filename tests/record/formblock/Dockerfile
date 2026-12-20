# syntax=docker/dockerfile:1
# Volto of example/volto with volto-form-block, for `make record-formblock`
# (tests/record/README.md).  Built as a project of cookieplone builds its
# frontend: the builder image, then the production image.
ARG VOLTO_VERSION=19.8.3
FROM plone/frontend-builder:${VOLTO_VERSION} AS builder
ARG FORMBLOCK_VERSION=3.20.0
RUN <<EOT
    set -e
    pnpm add -w volto-form-block@${FORMBLOCK_VERSION}
    printf 'module.exports = { addons: ["volto-form-block"], theme: "" };\n' > volto.config.js
    pnpm build
    # Without a TTY, pnpm asks before it removes the dev modules.
    CI=true pnpm install --prod
EOT

FROM plone/frontend-prod-config:${VOLTO_VERSION}
COPY --from=builder /app/ /app/
