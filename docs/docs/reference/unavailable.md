---
myst:
  html_meta:
    "description": "What Varnish answers while Plone or Volto is down."
    "property=og:description": "What Varnish answers while Plone or Volto is down."
    "property=og:title": "`plone/unavailable.vcl`"
    "keywords": "Plone, Varnish, plone-varnish, `plone/unavailable.vcl`"
---

# `plone/unavailable.vcl`

For what Varnish can't serve while Plone or Volto is down.  Down means that a
`.probe` of the backend marked it sick.

- `plone_unavailable_backend_error`: a fetch that failed gets a 503 with
  `Cache-Control: no-store` and `Retry-After: 30`, never stored.  A failed
  background refresh, or a forced fetch of `plone/cache-groups.vcl`, is
  abandoned instead: the stale page is served.
- `plone_unavailable_synth`: the same for a 503 of Varnish itself.  Call it
  before `plone_synth`.

The body:

- For `/++api++/`: `{"type": "ServiceUnavailable", "message": "..."}`, which
  Volto shows in its toast.  The message for GET and HEAD is
  `plone_unavailable_read_<language>`, for other methods (a save)
  `plone_unavailable_save_<language>`, set with `var.global_set` in
  `vcl_init`, as plain text without quotes or backslashes.  The language is the
  first folder after `/++api++/` (`/++api++/nl/...`), otherwise
  `plone_unavailable_language`, otherwise `en`.  Without a message for that
  language the one for `en`, without that a built in English one.
- Otherwise: `/etc/varnish/plone/unavailable.html`, an English page that tries
  again every 30 seconds and tells editors to keep their edit tab open.  Mount
  your own over it.  Varnish reads it once.  Its size doesn't matter, so it
  can have its CSS, fonts and images inline: nothing else of the site loads
  while it is down.
