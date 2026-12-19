---
myst:
  html_meta:
    "description": "Expire only the pages a change affects, with cache labels (RFC 9875)."
    "property=og:description": "Expire only the pages a change affects, with cache labels (RFC 9875)."
    "property=og:title": "Expire only the pages a change affects"
    "keywords": "Plone, Varnish, plone-varnish, cache labels, Cache-Groups, RFC 9875"
---

# Expire only the pages a change affects

This guide shows you how to let Varnish expire only the pages that show what an editor changed, with the cache labels of [RFC 9875](https://www.rfc-editor.org/rfc/rfc9875.html).
Pages can then be cached longer (with the `with-cache-labels` profile they expire in Varnish after ten minutes in Classic UI, after one minute for the REST API and Volto).
Give the backend in your `default.vcl` a `.probe` that fails when Plone is down: behind Traefik, a request through Traefik with the host name of the site.
Without one, Varnish takes Plone for healthy: while it is down, every visitor of an expired page waits for a new fetch that fails, before getting the expired page.

```{warning}
Plone sends cache labels only with the experimental branch `magic-wand` of [plone.app.caching](https://github.com/plone/plone.app.caching).
```

Include `plone/cache-groups.vcl` after `plone/caching.vcl`, and call its subroutines:

```vcl
include "plone/cache-groups.vcl";       # after caching.vcl

sub vcl_recv {
    ...
    call plone_block_junk;
    call plone_groups_recv;
    call plone_recv;
}
sub vcl_hit { call plone_groups_hit; }
sub vcl_backend_response {
    call plone_groups_backend_response;
    call plone_backend_response;
}
sub vcl_deliver {
    call plone_deliver;
    call plone_groups_deliver;
}
```

## On a Volto site

-   Call `plone_volto_recv` after `plone_groups_recv`, and `plone_volto_backend_response` after `plone_groups_backend_response`.
-   Use a Volto that takes the labels over from the REST API (experimental, branch `cache-labels`), so its pages have labels too.
-   Let Volto ask Plone directly, with `RAZZLE_INTERNAL_API_PATH`: the labels don't leave Varnish.
-   Set `querystringSearchGet` to `true`: a listing that Volto requests with a POST has no labels.

{doc}`/reference/cache-groups` describes each subroutine, and {doc}`/concepts/purging-strategy` why and how it was measured.
