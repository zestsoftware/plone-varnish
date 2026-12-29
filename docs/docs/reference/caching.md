---
myst:
  html_meta:
    "description": "How plone-varnish caches Plone and purges."
    "property=og:description": "How plone-varnish caches Plone and purges."
    "property=og:title": "`plone/caching.vcl`"
    "keywords": "Plone, Varnish, plone-varnish, `plone/caching.vcl`"
---

# `plone/caching.vcl`

- `plone_recv`:
  - PURGE bans every cached object with that URL, whatever `Host` the purger
    sends (Plone sends the host of Varnish, not the public one).  BAN takes a
    regular expression on the URL, for the host it is sent to.
  - Only GET and HEAD come from the cache.  Other methods are passed (not
    piped, so they count for the rate limit).  No websockets:
    `plone_block_junk` removes `Upgrade`.
  - Logged in users (`__ac` and `__ac_*`, `auth_token`, `_ZopeId`,
    `Authorization`) are passed, except for static resources (`++plone++`,
    `++resource++`, `++theme++`, `++webresource++`, but not
    `++resource++zmi/`), which are the same for everybody.
  - Cookies other than `statusmessages`, `I18N_LANGUAGE`, the clipboard
    (`__cp`, `__rf`), the single sign-on session (`beaker.session`,
    `authomatic`) and a load balancer's (`sticky`, `serverid`) are removed.
    A request that still has one of these, except the load balancer's, is
    passed: the page depends on it.  On Volto sites `plone_volto_recv`
    removes `I18N_LANGUAGE` first where the URL has a language, and keys the
    root on it (`x-plone-language`), which then is not passed for it.
  - JSON for a URL that also has an HTML page (plone.restapi with Classic UI)
    is passed.  Large media and archives are streamed, not stored.
- `plone_backend_response`: caches what the backend allows with
  `Cache-Control` (plone.app.caching), never responses with `Set-Cookie`,
  `private`, `no-cache` or `no-store`, nor responses without `Cache-Control`
  or `Surrogate-Control` (no plone.app.caching rule: they may be personal;
  `Expires` alone doesn't count).  404 for 5
  minutes, except a plain text 404: that comes from a proxy without a route
  yet (Traefik during a deploy), not from Plone.  Icons for a day.  Sitemaps
  (`sitemap.xml`, `sitemapN.xml`, with or without `.gz`, and
  `sitemap-index.xml`, also in a language folder) for an hour, for anonymous visitors; they have no
  `Cache-Control` and a PURGE doesn't reach them.  Errors are not cached; a failed background
  refresh keeps serving the stale page.  Stale pages are served for at most a
  minute while Plone is healthy.  While it is down, for the
  `stale-if-error` of the response (RFC 5861), otherwise a day (a minute
  for the pages that Volto renders without `Cache-Control`, 10 minutes for
  404, icons and sitemaps).  The grace is also
  how long an expired page is kept at all: with a short one, a page that is
  not visited often is gone when the backend goes down, and gets an error.
  Down means that a `.probe` of the
  backend marked it sick: without a probe Varnish takes it for healthy, and
  serves a stale page for a minute at most.  Text without `Content-Encoding`
  (HTML, JSON, JavaScript, XML, SVG) is stored compressed with gzip; a client
  without gzip gets it uncompressed.  Nothing is piped, also no
  websockets: a piped request skips the rate limit.
- `plone_deliver`: `X-Cache` (HIT or MISS), next to the `X-Cacheable` (why)
  that `plone_backend_response` set, and
  `s-maxage=0` for caches after this one, so a purge reaches everything.
- `plone_synth`: a plain error page with `Cache-Control: no-store, private`,
  so a cache in front of this one does not keep it, and redirects:
  `return (synth(301, "/new/path"))` in `vcl_recv`.
