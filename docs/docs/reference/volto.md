---
myst:
  html_meta:
    "description": "Caching of Volto's pages and build."
    "property=og:description": "Caching of Volto's pages and build."
    "property=og:title": "`plone/volto.vcl`"
    "keywords": "Plone, Varnish, plone-varnish, `plone/volto.vcl`"
---

# `plone/volto.vcl`

For Volto sites, on top of `plone/caching.vcl`:

- `plone_volto_recv`: `/ClassicUI`, the Classic UI next to Volto, gets a
  404 (`waf:classic-ui`) unless `var.global_set("plone_classic_ui", "allow")`
  is in the `vcl_init` of the site; the ZMI and Plone's tools stay blocked
  below it.  Volto's build under `/static/` comes from the cache for
  logged in users too.  On a multilingual site, an anonymous request for a
  path whose first segment is a language (`/nl/...`, `/++api++/nl/...`) loses
  its `I18N_LANGUAGE` cookie: the URL decides the language there, in Volto and
  in Plone, so the request is not passed for it.  The root (`/`) redirects
  to a language folder, chosen by `I18N_LANGUAGE` alone: that request keeps
  the cookie, and its value (a language, as below) goes in the cache key
  instead, through the header `x-plone-language` that the cached response
  varies on.  Any other value of the cookie is passed, as before.
- `plone_volto_backend_response`: pages that Volto renders have no
  `Cache-Control`; for anonymous visitors they are cached for 30 seconds and served stale for
  a minute more,
  and banned by a PURGE of their URL like the content they show.  Volto's
  `Set-Cookie: I18N_LANGUAGE` on a page in a language folder is removed for
  anonymous visitors, so the page can be cached; Volto sets the cookie again
  in the browser.  The same for the root.  Other cookies are kept, and then
  the page is not cached.  The redirect of the root is cached like a page,
  once for each language and once for visitors without the cookie; a PURGE of
  `/` bans all of them.  With the cookie, only the redirect to the folder of
  that language is kept: for a value that is not a language of the site, or
  the page of a site that is not multilingual, each request goes to Volto
  (`X-Cacheable: NO - not the language of the cookie`), so `/` has no more
  cached copies than the site has languages.  That response returns from
  `vcl_backend_response` here: `plone_backend_response`, and what comes
  after it in your `default.vcl`, don't run for it.  Browsers and caches
  after Varnish see `Vary: Cookie` (`plone_deliver`).
  Volto itself should stop setting the cookie on the response:
  [plone/volto#8561](https://github.com/plone/volto/issues/8561).

A language is two letters, optionally with a region (`pt-br`), as in
plone.app.multilingual.  On a site that is not multilingual, a top level
folder with a two letter name is treated the same: harmless, because without
plone.app.multilingual the cookie only sets the interface language.
