---
myst:
  html_meta:
    "description": "Varnish protection rules (WAF) and caching for Plone 6"
    "property=og:description": "Varnish protection rules (WAF) and caching for Plone 6"
    "property=og:title": "plone-varnish"
    "keywords": "plone-varnish, documentation, Varnish protection rules (WAF) and caching for Plone 6"
---

# plone-varnish

**The first line of defense for your Plone site, right behind the firewall.**

plone-varnish is a shared Varnish configuration and image for Plone 6, Classic UI and Volto.
It answers scanners, scrapers and malformed requests in Varnish itself, and lets only real visitors through to Plone, from a cache that knows how Plone works: a web application firewall (WAF) with rules written for Plone, plus rate limiting and caching.

-   New here? {doc}`tutorials/try-the-examples` runs it on your own machine.
-   {doc}`how-to-guides/set-up` puts it in front of your site.
-   {doc}`reference/protection` lists every rule, and {doc}`reference/security-terms` maps them to OWASP CRS, CWE, CAPEC and OWASP Automated Threats.
-   {doc}`concepts/request-flow` explains why a request goes through Traefik twice.

The code is on [GitHub](https://github.com/zestsoftware/plone-varnish).
What each release changes for a site is in the [release notes](https://github.com/zestsoftware/plone-varnish/blob/2.0.x/RELEASE_NOTES.md).

```{toctree}
:caption: Tutorials
:maxdepth: 2
:hidden: true

tutorials/index
```

```{toctree}
:caption: How to guides
:maxdepth: 2
:hidden: true

how-to-guides/index
```

```{toctree}
:caption: Concepts
:maxdepth: 2
:hidden: true

concepts/index
```

```{toctree}
:caption: Reference
:maxdepth: 2
:hidden: true

reference/index
```

```{toctree}
:caption: Appendices
:maxdepth: 2
:hidden: true

glossary
genindex
```
