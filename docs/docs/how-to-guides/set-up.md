---
myst:
  html_meta:
    "description": "Put plone-varnish in front of a Plone site, with Traefik, for Volto or Classic UI."
    "property=og:description": "Put plone-varnish in front of a Plone site, with Traefik, for Volto or Classic UI."
    "property=og:title": "Put plone-varnish in front of your site"
    "keywords": "Plone, Varnish, plone-varnish, Put plone-varnish in front of your site"
---

# Put plone-varnish in front of your site

This guide shows you how to put plone-varnish in front of a Plone 6 site that runs in Docker, with Traefik as the reverse proxy.
Start from the example of your user interface, [`example/volto`](https://github.com/zestsoftware/plone-varnish/tree/main/example/volto) or [`example/classic`](https://github.com/zestsoftware/plone-varnish/tree/main/example/classic), and change what is specific to your site.
To try the example first, follow {doc}`/tutorials/try-the-examples`.

## 1. `docker-compose.yml`

-   Use the image `ghcr.io/zestsoftware/plone-varnish` instead of `build: ../..`, and pin a release tag: see {doc}`/reference/image`.
-   Replace `plone.localhost` with the host name of your site: in the `Host` rules of the routers, in the rewrites, and in `RAZZLE_API_PATH` of Volto.
    Behind TLS, the rewrites start with `/VirtualHostBase/https/<host>:443/`.
-   Keep the routers to Volto and Plone on the internal entrypoint only, so nobody can skip Varnish.
-   Give Traefik and Varnish fixed addresses.
    If you pick another network, change the addresses in three places together: the `trustedIPs` of Traefik's internal entrypoint (Varnish), and `plone_proxies` (Traefik) and `plone_purge` (the network) in `default.vcl`.

For a Volto site, the result looks like this:

```yaml
services:
  traefik:
    image: traefik:v3.8
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --entrypoints.web.address=:80
      - --entrypoints.internal.address=:8000
      - --entrypoints.internal.forwardedHeaders.trustedIPs=172.31.231.11
    ports:
      - "80:80"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks:
      default:
        ipv4_address: 172.31.231.10

  varnish:
    image: ghcr.io/zestsoftware/plone-varnish:2
    volumes:
      - ./default.vcl:/etc/varnish/default.vcl:ro
    networks:
      default:
        ipv4_address: 172.31.231.11
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-varnish.loadbalancer.server.port=80
      - traefik.http.routers.rt-public.rule=Host(`plone.localhost`)
      - traefik.http.routers.rt-public.entrypoints=web
      - traefik.http.routers.rt-public.service=svc-varnish

  frontend:
    image: plone/plone-frontend:19.8.3
    environment:
      RAZZLE_API_PATH: http://plone.localhost
      RAZZLE_INTERNAL_API_PATH: http://backend:8080/Plone
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-frontend.loadbalancer.server.port=3000
      - traefik.http.routers.rt-frontend.rule=Host(`plone.localhost`)
      - traefik.http.routers.rt-frontend.entrypoints=internal
      - traefik.http.routers.rt-frontend.service=svc-frontend

  backend:
    image: plone/plone-backend:6.2.4
    environment:
      SITE: Plone
    volumes:
      - data:/data
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-backend.loadbalancer.server.port=8080
      - traefik.http.routers.rt-api.rule=Host(`plone.localhost`) && PathPrefix(`/++api++`)
      - traefik.http.routers.rt-api.entrypoints=internal
      - traefik.http.routers.rt-api.service=svc-backend
      - traefik.http.routers.rt-api.middlewares=mw-vhm-api
      - "traefik.http.middlewares.mw-vhm-api.replacepathregex.regex=^/\\+\\+api\\+\\+($$|/.*)"
      - "traefik.http.middlewares.mw-vhm-api.replacepathregex.replacement=/VirtualHostBase/http/plone.localhost:80/Plone/++api++/VirtualHostRoot$$1"

networks:
  default:
    ipam:
      config:
        - subnet: 172.31.231.0/24

volumes:
  data: {}
```

## 2. `default.vcl`

Put it next to `docker-compose.yml`.
It holds only what is specific to your site, and includes the rules:

-   `plone_proxies`: the proxies in front of Varnish, Traefik and a load balancer in front of it, if any.
    Call `plone_strip_proxy` in `plone_strip_proxies` once for each.
-   `plone_purge`: who may send PURGE and BAN, the containers of your stack.
-   `plone_waf_policy`: `basic` lets the endpoints that your site adds to the REST API through, without any setting.
    `strict` blocks them until you name them, and pages named `metrics`: see {doc}`strict-waf`.
-   `plone_classic_ui` (Volto only): `allow` opens `/ClassicUI`.
-   Your own redirects and blocks go in `vcl_recv`, between `plone_block_junk` and `plone_recv`.

Keep every call.  Varnish refuses a `default.vcl` that never calls one of them, but not one that calls `plone_ratelimit` or `plone_forward_client_ip` in only one of their two subroutines: keep both.

```vcl
vcl 4.1;

include "plone/client.vcl";
include "plone/protection.vcl";
include "plone/caching.vcl";
include "plone/volto.vcl";               # Volto only

backend traefik {
    .host = "traefik";
    .port = "8000";                      # Traefik's internal entrypoint
}

# The proxies between the client and Varnish, and nothing else.
acl plone_proxies {
    "172.31.231.10";                     # Traefik
}

# Once per proxy hop: here only Traefik.
sub plone_strip_proxies {
    call plone_strip_proxy;
}

# Who may PURGE and BAN, directly: the containers of the stack.
acl plone_purge {
    "localhost";
    "172.31.231.0"/24;
}

# Endpoints that your site adds to the REST API: "basic" or "strict".
# Access to /ClassicUI: "block" (a 404) or "allow".  Volto only.
# The biggest form or JSON body (upload) in a request; a bigger one gets a 413.
sub vcl_init {
    var.global_set("plone_waf_policy", "basic");
    var.global_set("plone_classic_ui", "block");   # Volto only
    var.global_set("plone_body_limit", "10MB");
}

sub vcl_recv {
    set req.backend_hint = traefik;
    call plone_detect_client_ip;
    call plone_block_junk;
    # Your own redirects and blocks go here.
    call plone_volto_recv;               # Volto only
    call plone_recv;                     # last: it returns
}

sub vcl_miss { call plone_ratelimit; }
sub vcl_pass { call plone_ratelimit; }
sub vcl_pipe { call plone_forward_client_ip; }
sub vcl_backend_fetch { call plone_forward_client_ip; }

sub vcl_backend_response {
    call plone_volto_backend_response;   # Volto only
    call plone_backend_response;
}

sub vcl_deliver { call plone_deliver; }
sub vcl_synth { call plone_synth; }
```

## 3. Plone

Install plone.app.caching, import "With caching proxy", and enable purging to
`http://varnish:80`.  Varnish caches only what Plone allows, so these
settings decide how much it can do: see {doc}`plone-settings`.

## For a Classic UI site

Leave out the frontend, `volto.vcl` and its two calls, and route all paths on
the internal entrypoint to Plone with one rewrite: `^/(.*)` →
`/VirtualHostBase/http/plone.localhost:80/Plone/VirtualHostRoot/$1`.

## Keep the site up while Plone or Volto is down

Without a probe, Varnish takes Plone and Volto for healthy, and serves an
expired page for at most a minute while they restart.  Give each a backend
with a probe, and include `plone/unavailable.vcl` for a page instead of the
error of Varnish: see {doc}`backend-down`.

## If editors upload files over 10 MB

A form or JSON body over 10 MB gets a 413.
Volto sends files as JSON, in base64: a third bigger than the file.
Set the limit to the biggest file your editors upload, plus a third, in `vcl_init`:

```vcl
sub vcl_init {
    var.global_set("plone_body_limit", "100MB");
}
```

## If a rate limit is too low for your site

Many people behind one address, such as a school that sends a registration
form, can use up a limit.  They get a 429, and Varnish logs the limit
(`waf:ratelimit-form`):

```
varnishlog -g request -q 'VCL_Log ~ "^waf:ratelimit" and RespStatus == 429'
```

Set that limit higher in `vcl_init`, as a number and a period, with the
name of the limit after `plone_ratelimit_`:

```vcl
sub vcl_init {
    var.global_set("plone_ratelimit_form", "200/1h");
}
```

The names and their defaults are in the reference of
{doc}`/reference/protection`.  Reload Varnish to apply it.

## If editors log in only internally or over a VPN

Without a setting, anyone can try passwords on the public site: on the login
forms, the REST API, and with HTTP Basic authentication on any page.
Close the logins for requests through your proxies in `vcl_init`:

```vcl
sub vcl_init {
    var.global_set("plone_allow_login_from", "internal");
}
```

Editors then log in on Varnish directly, at an address that only the internal
network or the VPN reaches, without Traefik or a load balancer in between.
Through `plone_proxies` the login forms get a 404, and a password or token a
403.
Varnish doesn't check where a direct request comes from: limit its port to the internal network and the VPN in the firewall.
With `backend` nobody logs in through Varnish, also directly: only on Plone itself.

A page of your site with the name of a login form, such as `/events/register`,
gets a 404 too: add its path to the allow list ({doc}`false-positives`).
Reload Varnish to apply it.
