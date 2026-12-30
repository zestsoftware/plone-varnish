---
myst:
  html_meta:
    "description": "Close the logins of Plone on the public site, so editors log in only on Plone itself, with plone_allow_login_from."
    "property=og:description": "Close the logins of Plone on the public site, so editors log in only on Plone itself, with plone_allow_login_from."
    "property=og:title": "Close the logins on the public site"
    "keywords": "Plone, Varnish, plone-varnish, login, Close the logins on the public site"
---

# Close the logins on the public site

Without a setting, anyone can try passwords on the public site: on the login
forms, the REST API, and with HTTP Basic authentication on any page.  The
rate limit on logins slows them down, but doesn't stop them.  If your editors
don't log in on the public address, close the logins there with
`plone_allow_login_from`.

## 1. Choose where editors log in

| Value | Editors log in | Visitors |
|---|---|---|
| `public` (default) | on the public site, as without the setting | can try passwords |
| `backend` | only on Plone itself, around Varnish | no way to log in through Varnish |

With `backend`, editors work on Plone at an address that only the internal
network or the VPN reaches, such as the port of the backend container
published on an internal address, or through an SSH tunnel:

```yaml
  backend:
    ports:
      - "10.0.0.5:8080:8080"
```

## 2. Set it in `default.vcl`

Add the setting to `vcl_init` in your `default.vcl`:

```vcl
sub vcl_init {
    var.global_set("plone_allow_login_from", "backend");
}
```

Reload Varnish.  Do this on a test server first.

A value that is not `public`, `internal` or `backend` closes the logins as
`backend` does, and Varnish logs `login-setting:` with each request: check
the spelling if you see it.

## 3. Check that the logins are closed

Through the public site, the login form gets a 404 and a password a 403:

```
curl -s -o /dev/null -w '%{http_code}\n' https://www.example.org/login
curl -s -o /dev/null -w '%{http_code}\n' -u admin:x https://www.example.org/
```

```
404
403
```

Varnish logs each refused login as `waf:login-off`:

```
varnishlog -g request -q 'VCL_Log ~ "^waf:login-off"'
```

Visitors who still have a login cookie are anonymous from then on: Varnish
removes the cookies `__ac` and `auth_token`.

## If a page of your site gets a 404

A page with the name of a login form, such as `/events/register` or
`/about/login`, gets a 404 too.  Add its path to the allow list, see
{doc}`false-positives`:

```
^/events/register$ -> allow
```

## Open the logins again

Set the value to `public`, or remove the line, and reload Varnish.

## Behind a proxy of your own at the edge

`internal` is for a setup where the public site comes in through a proxy at
the edge, and the internal network or the VPN reaches plone-varnish
directly, without a proxy in between:

```vcl
sub vcl_init {
    var.global_set("plone_allow_login_from", "internal");
}
```

Requests through a proxy in `plone_proxies` can't log in, and requests
straight to Varnish can: editors log in at the address of Varnish itself.
Varnish doesn't check where a direct request comes from: limit its port to
the internal network and the VPN in the firewall.  A request with more than
one address in `X-Forwarded-For` counts as one through a proxy.

Varnish passes a direct request to its backend with the host name the editor
used.  That works when Varnish sends requests to Plone, as for a Classic UI
site without Traefik.  With Traefik behind Varnish, as in the examples,
Traefik needs a router for that host name; and Volto sends the login to
`RAZZLE_API_PATH`, the public address.

What each value refuses is in the reference: {ref}`protection-login`.
