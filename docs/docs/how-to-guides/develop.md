---
myst:
  html_meta:
    "description": "Test plone-varnish, and record what Volto and Classic UI send."
    "property=og:description": "Test plone-varnish, and record what Volto and Classic UI send."
    "property=og:title": "Test changes to the rules"
    "keywords": "Plone, Varnish, plone-varnish, Test changes to the rules"
---

# Test changes to the rules

```
make test
```

builds the image, runs the varnishtest cases in `tests/` and compiles the
`default.vcl` of both examples.  Needs Docker.

`make record` records every call a real Volto makes to Plone and writes `tests/volto_traffic.vtc`, `make record-formblock` does the same for volto-form-block with collective.volto.formsupport and writes `tests/formblock_traffic.vtc`; `make drive-classic` drives Classic UI in a browser through the rules.  See [tests/record/README.md](https://github.com/zestsoftware/plone-varnish/blob/main/tests/record/README.md).
