---
myst:
  html_meta:
    "description": "The path of a request through Traefik, Varnish and Plone, and why."
    "property=og:description": "The path of a request through Traefik, Varnish and Plone, and why."
    "property=og:title": "About the path of a request"
    "keywords": "Plone, Varnish, plone-varnish, About the path of a request"
---

# About the path of a request

```
client → (load balancer) → Traefik, public entrypoint → Varnish
       → Traefik, internal entrypoint: VirtualHostMonster rewrite → Volto / Plone
```

- **Varnish sees the public URL.**  The VirtualHostMonster rewrite happens
  behind Varnish, when Traefik routes the request a second time.  So the rules
  work on public paths, the same for every site, and a PURGE of a path matches
  what is in the cache.
- **Varnish goes back to Traefik on an internal entrypoint** that is not
  published.  Not on the public entrypoint with a router that matches a
  header such as `X-Varnish-Routed`: anybody can send that header and skip
  Varnish.
- **The client comes from `X-Forwarded-For`.**  Every proxy in front of
  Varnish appends to it.  The first proxy you control trusts nothing from the
  internet; each next one trusts the one before it (Traefik:
  `forwardedHeaders.trustedIPs`).  Varnish passes only the client on, and
  Traefik's internal entrypoint trusts Varnish, so Plone and Volto see the
  client.

## Every subroutine is called

Varnish refuses VCL with a subroutine that is never called, so once you
include a file you have to call all of its `plone_*` subroutines.  That is on
purpose: forgetting one is a compile error, not a hole you find later.  Not
for `plone_forward_client_ip` and `plone_ratelimit`, which are called twice
(`vcl_pipe` and `vcl_backend_fetch`, `vcl_miss` and `vcl_pass`): leaving out
one of their calls compiles, and leaves a hole.
