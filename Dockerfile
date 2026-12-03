# syntax=docker/dockerfile:1
ARG VARNISH_VERSION=9.1
FROM varnish:${VARNISH_VERSION}

# The release of collective.matomoaitracker that vcl/matomoaitracker.vcl comes
# from, unchanged: `make update-matomoaitracker VERSION=...` takes it from PyPI,
# `make check-matomoaitracker` checks it.
ARG MATOMOAITRACKER_VERSION=1.0.0a2

LABEL org.opencontainers.image.title="plone-varnish" \
      org.opencontainers.image.description="Varnish with shared protection rules for Plone sites behind Traefik." \
      org.opencontainers.image.source="https://github.com/zestsoftware/plone-varnish" \
      org.opencontainers.image.vendor="Zest Software" \
      org.opencontainers.image.licenses="MIT" \
      io.github.collective.matomoaitracker.version="${MATOMOAITRACKER_VERSION}"

# Included from the default.vcl of each project.
COPY vcl/plone/ /etc/varnish/plone/

# collective.matomoaitracker's AI bot logging, for sites that include it.
COPY vcl/matomoaitracker.vcl /etc/varnish/matomoaitracker.vcl
