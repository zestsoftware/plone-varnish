# syntax=docker/dockerfile:1
ARG VARNISH_VERSION=9.1
FROM varnish:${VARNISH_VERSION}

# The official image has the Debian packages of the debian:<release>-slim it
# was built on, which is refreshed about once a month, and does not upgrade
# them: install the updates, security fixes included.  The nightly rebuild
# (.github/workflows/rebuild.yml) rebuilds the latest release when an update
# is pending.
USER root
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /var/log/apt/* /var/log/dpkg.log
USER varnish

# The release of collective.matomoaitracker that vcl/matomoaitracker.vcl comes
# from, unchanged: `make update-matomoaitracker VERSION=...` takes it from PyPI,
# `make check-matomoaitracker` checks it.
ARG MATOMOAITRACKER_VERSION=1.1.0

# The release of plone-csp-reporting that vcl/csp-reporting.vcl comes from,
# unchanged: `make update-csp-reporting VERSION=...` takes it from GitHub,
# `make check-csp-reporting` checks it.
ARG CSP_REPORTING_VERSION=1.0.0

LABEL org.opencontainers.image.title="plone-varnish" \
      org.opencontainers.image.description="Varnish with shared protection rules for Plone sites behind Traefik." \
      org.opencontainers.image.source="https://github.com/zestsoftware/plone-varnish" \
      org.opencontainers.image.vendor="Zest Software" \
      org.opencontainers.image.licenses="MIT" \
      io.github.collective.matomoaitracker.version="${MATOMOAITRACKER_VERSION}" \
      io.github.zestsoftware.plone-csp-reporting.version="${CSP_REPORTING_VERSION}"

# Included from the default.vcl of each project.
COPY vcl/plone/ /etc/varnish/plone/

# collective.matomoaitracker's AI bot logging, for sites that include it.
COPY vcl/matomoaitracker.vcl /etc/varnish/matomoaitracker.vcl

# plone-csp-reporting's limit on CSP reports, for sites that include it.
COPY vcl/csp-reporting.vcl /etc/varnish/csp-reporting.vcl

# The allow list of plone_block_junk, empty: a site mounts a directory with its
# own plone.rules over /etc/varnish/allow/.
COPY vcl/allow/ /etc/varnish/allow/
