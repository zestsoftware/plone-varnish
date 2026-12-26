---
myst:
  html_meta:
    "description": "Cache labels (RFC 9875): expire only the pages a change affects."
    "property=og:description": "Cache labels (RFC 9875): expire only the pages a change affects."
    "property=og:title": "`plone/cache-groups.vcl`"
    "keywords": "Plone, Varnish, plone-varnish, `plone/cache-groups.vcl`"
---

# `plone/cache-groups.vcl`

On top of `plone/caching.vcl`, for a Plone that sends
cache labels (experimental: [plone.app.caching](https://github.com/plone/plone.app.caching),
branch `magic-wand`):

- Plone gives each page labels for what it shows, in the `Cache-Groups` header
  of [RFC 9875](https://www.rfc-editor.org/rfc/rfc9875.html).  A change expires
  only the pages with the labels it affects, so pages can be cached longer
  (with the `with-cache-labels` profile they expire in Varnish after ten minutes in Classic UI, after one minute for the REST API and Volto).
- `plone_groups_recv`: a PURGE of `/@@purge-labels/<label>,<label>`, only from
  `plone_purge`.
- `plone_groups_backend_response`: the `Cache-Group-Invalidation` header on the
  response to any request but GET and HEAD (on those it is ignored); the
  header is always removed.  The pages have expired before the
  editor sees the result.
- `plone_groups_hit`: while Plone is healthy, nobody gets an expired page
  with labels (one without labels is served stale for a minute, as in
  `plone/caching.vcl`).  While
  it is down, or when the new page can't be fetched, an expired page is better
  than none.  Down means that a `.probe` of the backend marked it sick:
  without one, Varnish takes Plone for healthy, fetches an expired page again
  first, and serves it only when that fails (an error, a timeout).  Then
  each visitor waits for that fetch.
- `plone_groups_deliver`: the labels don't leave Varnish.

To use it: {doc}`/how-to-guides/cache-labels`.

Why, and how it was measured: {doc}`/concepts/purging-strategy`.
