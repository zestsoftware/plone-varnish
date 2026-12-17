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
  only the pages with the labels it affects, so pages can be cached for a day.
- `plone_groups_recv`: a PURGE of `/@@purge-labels/<label>,<label>`, only from
  `plone_purge`.
- `plone_groups_backend_response`: the `Cache-Group-Invalidation` header on the
  response to a POST, PUT, PATCH or DELETE.  The pages have expired before the
  editor sees the result.
- `plone_groups_hit`: while Plone is healthy, nobody gets an expired page.  While
  it is down, an expired page is better than none.
- `plone_groups_deliver`: the labels don't leave Varnish.

To use it: {doc}`/how-to-guides/cache-labels`.

Why, and how it was measured: {doc}`/concepts/purging-strategy`.
