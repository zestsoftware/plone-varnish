---
myst:
  html_meta:
    "description": "The client address, X-Forwarded-For and who may purge."
    "property=og:description": "The client address, X-Forwarded-For and who may purge."
    "property=og:title": "`plone/client.vcl`"
    "keywords": "Plone, Varnish, plone-varnish, `plone/client.vcl`"
---

# `plone/client.vcl`

- `plone_detect_client_ip`: sets `req.http.x-client-ip` from
  `X-Forwarded-For`, skipping your own proxies from the right (a fixed number
  of hops, and only addresses in `plone_proxies`).  Addresses the client put in
  front itself are ignored.  And `req.http.x-client-key`, the client for
  the rate limits of `plone/protection.vcl`: the address, or for IPv6 its
  /64 (a household or office has many addresses), when the address writes
  its first four groups.  It also removes the `sentry-trace` and `baggage`
  headers of visitors: with those, anyone can force Sentry in Volto and Plone
  to trace a request, whatever the sample rate, and use up the quota.  Direct
  requests from `plone_purge`, your own services, keep them.  A
  trace that Sentry starts in the browser is therefore not continued on the
  server.
- `plone_forward_client_ip`: sends only that client to the backend in
  `X-Forwarded-For`, so Traefik, Volto and Plone can't be given a forged one.
- `plone_purge_allowed`: PURGE and BAN only directly from `plone_purge`, never
  through a proxy; otherwise a 405.
- `plone_ratelimit_setting`: the limit `plone_ratelimit_<name>` that a site
  sets in `vcl_init` (`<number>/<period>`), otherwise the default.  Called by
  `plone_ratelimit` and `plone_deliver`; the names and defaults are in
  {doc}`protection`.
