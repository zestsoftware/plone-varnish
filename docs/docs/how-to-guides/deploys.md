---
myst:
  html_meta:
    "description": "Empty the Varnish cache after a deploy of the backend or the frontend."
    "property=og:description": "Empty the Varnish cache after a deploy of the backend or the frontend."
    "property=og:title": "Empty the cache after a deploy"
    "keywords": "Plone, Varnish, plone-varnish, Empty the cache after a deploy"
---

# Empty the cache after a deploy

A deploy can change anything on a page: the theme, translations, templates,
JavaScript.  So empty the whole cache after each deploy of the backend or the
frontend, as the last step, when all old containers have stopped:

```
docker exec <varnish container> varnishadm ban "obj.status != 0"
```

That is every page and file, of every site behind this Varnish.  The first
visitors after it wait for Plone, so deploy outside office hours.
