---
myst:
  html_meta:
    "description": "Keep a Volto site readable while Plone or Volto is down."
    "property=og:description": "Keep a Volto site readable while Plone or Volto is down."
    "property=og:title": "Keep the site up while Plone or Volto is down"
    "keywords": "Plone, Volto, Varnish, plone-varnish, probe, grace, maintenance page"
---

# Keep the site up while Plone or Volto is down

This guide shows you how to let Varnish serve the pages it has while Plone or Volto restarts (a deploy, a crash), and answer the rest with a page or a JSON error that says so.
`example/volto` is set up this way.

Varnish keeps a cached page after it expired for a day, or for as long as its `stale-if-error` says (`beresp.grace`, {doc}`../reference/caching`).
Grace is also how long Varnish keeps a page after it expired: a page is gone after its TTL plus its grace.
With a short grace, a page that is not visited often is no longer in the cache when Plone goes down, and its visitors get an error instead (the page of `plone/unavailable.vcl`).
With a day, every page that was cached in the last day is still there.
While Plone is healthy, an expired page is still served for at most a minute.
A page that Volto renders without `Cache-Control` is kept for a minute.
It serves that page only while the backend is down, and it only knows that from a probe.

```{warning}
Volto sends `Cache-Control` on the pages it renders only with cache labels ({doc}`cache-labels`), from the experimental branch `cache-labels` of Volto.
```
A visitor who is logged in, and a page that is not in the cache, get the page of `plone/unavailable.vcl` instead.

## 1. A probe for Plone and one for Volto

In `docker-compose.yml`, give each a route on Traefik's internal entrypoint with a host name of its own, and leave the probes out of the access log:

```yaml
  frontend:
    labels:
      - traefik.http.routers.rt-frontend-probe.rule=Host(`varnish-probe-volto`) && Path(`/ok`)
      - traefik.http.routers.rt-frontend-probe.entrypoints=internal
      - traefik.http.routers.rt-frontend-probe.service=svc-frontend
      - traefik.http.routers.rt-frontend-probe.observability.accessLogs=false

  backend:
    labels:
      - traefik.http.routers.rt-backend-probe.rule=Host(`varnish-probe`) && Path(`/ok`)
      - traefik.http.routers.rt-backend-probe.entrypoints=internal
      - traefik.http.routers.rt-backend-probe.service=svc-backend
      - traefik.http.routers.rt-backend-probe.observability.accessLogs=false
```

## 2. A backend per probe in `default.vcl`

Replace the one `traefik` backend by `plone` and `volto`, both to Traefik, each with its probe, and choose one per request in `vcl_recv`.
A page needs both: Volto renders it with the REST API, so the one that is down counts.
Copy `backend plone`, `backend volto` and `sub site_backend` from `example/volto/default.vcl`, then:

```vcl
include "plone/unavailable.vcl";

sub vcl_recv {
    call site_backend;
    call plone_detect_client_ip;
    ...
}

sub vcl_backend_error { call plone_unavailable_backend_error; }

sub vcl_synth {
    call plone_unavailable_synth;
    call plone_synth;
}
```

## 3. The page and the messages

`plone/unavailable.vcl` answers what Varnish can't serve with a 503:

-   A page from `/etc/varnish/plone/unavailable.html`, in English.
    Mount your own there, with your language and logo.
-   For the REST API (`/++api++/`), a JSON error that Volto shows in its toast: a different message for a save than for reading.
    Set them for the languages of your site in `vcl_init`; see {doc}`../reference/unavailable`.

## Check it

```
docker compose stop backend
```

After about 4 seconds, `varnishadm backend.list` shows `plone` as sick.
A page that was in the cache still shows; the page of `unavailable.html` shows when you are logged in.
Start Plone again with `docker compose start backend`.
