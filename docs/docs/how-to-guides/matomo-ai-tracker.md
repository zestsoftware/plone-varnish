---
myst:
  html_meta:
    "description": "Track AI bots in Matomo with collective.matomoaitracker behind plone-varnish."
    "property=og:description": "Track AI bots in Matomo with collective.matomoaitracker behind plone-varnish."
    "property=og:title": "Track AI bots with Matomo AI Tracker"
    "keywords": "Plone, Varnish, plone-varnish, Track AI bots with Matomo AI Tracker"
---

# Track AI bots with Matomo AI Tracker

`matomoaitracker.vcl`, for sites that track AI bots in Matomo with
[collective.matomoaitracker](https://github.com/collective/collective.matomoaitracker):

- The add-on's `varnish/matomoaitracker.vcl`, unchanged, of the release in the
  image label `io.github.collective.matomoaitracker.version`.  Use the
  add-on, its shipper and varnishncsa images of that release.  A site with a
  varnishncsa of its own (its own image, or a service without Docker) also
  uses that release's `varnishncsa/ai-bots.format`: with an older one, the
  add-on silently drops the AI agents it knows only by their
  `Signature-Agent`.
- `matomoaitracker_recv` writes `ai-bot:<category>` to the Varnish log for AI
  bots, including AI agents that browse with a real browser and sign their
  requests (`Signature-Agent`, Web Bot Auth) as `agent`, and answers `@@matomoaitracker` with a 404;
  `matomoaitracker_backend_fetch` keeps the classification from the backend.
  Call them after `plone_detect_client_ip` and before `plone_block_junk`, so
  AI bots that ask for junk are logged too:

  ```vcl
  include "matomoaitracker.vcl";          # after the plone includes

  sub vcl_recv {
      set req.backend_hint = traefik;
      call plone_detect_client_ip;
      call matomoaitracker_recv;
      call plone_block_junk;
      ...
  }

  sub vcl_backend_fetch {
      call matomoaitracker_backend_fetch;
      call plone_forward_client_ip;
  }
  ```

  The add-on's `examples/plone-varnish/` has the whole stack.
