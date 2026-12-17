---
myst:
  html_meta:
    "description": "Terms used in the plone-varnish documentation."
    "property=og:description": "Terms used in the plone-varnish documentation."
    "property=og:title": "Glossary"
    "keywords": "Plone, documentation, glossary, term, definition"
---

(glossary-label)=

# Glossary

```{glossary}
:sorted: true

Plone
    [Plone](https://plone.org/) is an open source content management system.
    plone-varnish works with Plone 6, with Classic UI and with Volto.

Volto
    The React frontend of Plone 6.
    It renders the pages and asks Plone for content through the REST API.

Classic UI
    The pages that Plone renders itself, without Volto.

Varnish
    [Varnish](https://varnish-cache.org/) is a caching reverse proxy, configured with VCL.

VCL
    The Varnish Configuration Language.
    plone-varnish is a set of VCL files, `include`d by the `default.vcl` of a site.

WAF
    A web application firewall: rules that refuse requests to a web application that are attacks or that it does not need.

Traefik
    [Traefik](https://traefik.io/traefik/) is the reverse proxy in front of and behind Varnish in the examples.

VirtualHostMonster
    The part of Zope that lets Plone build its URLs from a path such as `/VirtualHostBase/http/plone.localhost:80/Plone/VirtualHostRoot/`.

plone.app.caching
    The Plone add-on that sets the caching headers and sends purge requests to Varnish.

OWASP CRS
    The [OWASP Core Rule Set](https://coreruleset.org/), a generic rule set for web application firewalls.
    plone-varnish uses its terms to classify its rules.

CWE
    [Common Weakness Enumeration](https://cwe.mitre.org/), a list of types of weaknesses in software.

CAPEC
    [Common Attack Pattern Enumeration and Classification](https://capec.mitre.org/), a list of attack patterns.

OAT
    The [OWASP Automated Threats to Web Applications](https://owasp.org/www-project-automated-threats-to-web-applications/), such as scraping and credential stuffing.
```
