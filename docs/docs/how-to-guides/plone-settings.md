---
myst:
  html_meta:
    "description": "The caching settings in Plone that decide how much Varnish caches."
    "property=og:description": "The caching settings in Plone that decide how much Varnish caches."
    "property=og:title": "Configure caching in Plone"
    "keywords": "Plone, Varnish, plone-varnish, Configure caching in Plone"
---

# Configure caching in Plone

Varnish only caches what Plone allows, so the caching settings decide how
much it does.  Tried with Plone 6.2 (see the examples):

- A new Classic UI site does not have plone.app.caching installed: install
  it in Site Setup → Add-ons first.
- In Site Setup → Caching, import the profile "With caching proxy", enable
  caching and purging, with caching proxy `http://varnish:80` (the Varnish
  service, directly, not through Traefik), and leave "Virtual host rewriting
  takes place in front of the caching proxy" off: the rewrite happens behind
  Varnish.
- That profile caches resources (a year), files and feeds (a day) in
  Varnish, but not pages: `plone.content.itemView` and
  `plone.content.folderView` get `weakCaching`, which is `private`.  Map
  them to `moderateCaching` to cache pages too.
- Plone only purges the content types in "Content types to purge" (File,
  Image and News Item by default).  Add the types whose pages you cache, or
  an edited page stays old in Varnish until its TTL ends.
