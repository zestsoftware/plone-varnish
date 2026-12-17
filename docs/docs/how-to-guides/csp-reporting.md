---
myst:
  html_meta:
    "description": "Collect Content-Security-Policy reports with plone-csp-reporting behind plone-varnish."
    "property=og:description": "Collect Content-Security-Policy reports with plone-csp-reporting behind plone-varnish."
    "property=og:title": "Collect CSP reports"
    "keywords": "Plone, Varnish, plone-varnish, Collect CSP reports"
---

# Collect CSP reports

`csp-reporting.vcl`, for sites that collect the Content-Security-Policy
reports of browsers with
[plone-csp-reporting](https://github.com/zestsoftware/plone-csp-reporting):

- Its `vcl/csp-reporting.vcl`, unchanged, of the release in the image label
  `io.github.zestsoftware.plone-csp-reporting.version`.
- `csp_reporting_recv` passes the POSTs to `/csp-report` on, never cached,
  and lets each client send at most 20 a minute; the rest get an empty 204
  from `csp_reporting_synth`.  Anything but a POST gets a 405.  Call it after
  `plone_block_junk`, and `csp_reporting_synth` before `plone_synth`:

  ```vcl
  include "csp-reporting.vcl";            # after the plone includes

  sub vcl_recv {
      set req.backend_hint = traefik;
      call plone_detect_client_ip;
      call plone_block_junk;
      call csp_reporting_recv;
      call plone_volto_recv;
      call plone_recv;
  }

  sub vcl_synth {
      call csp_reporting_synth;
      call plone_synth;
  }
  ```

  The README of plone-csp-reporting has the rest: the container, the
  policy in Traefik, and the logs.
