---
myst:
  html_meta:
    "description": "Find the requests that plone-varnish blocks in the Varnish log, also as JSON."
    "property=og:description": "Find the requests that plone-varnish blocks in the Varnish log, also as JSON."
    "property=og:title": "See what is blocked"
    "keywords": "Plone, Varnish, plone-varnish, See what is blocked"
---

# See what is blocked

Each blocked request logs the rule that blocked it, the type of attack in
standard terms and the client address, see
{doc}`/reference/security-terms` for all rules.  A request that a line of
the allow list let through logs `waf:allowed`; leave those out:

```
varnishlog -g request -q 'VCL_Log ~ "^waf:(?!allowed$)"'
```

A log of blocked requests as JSON, one line each, with `varnishncsa -j`:

```
varnishncsa -j -q 'VCL_Log ~ "^waf:(?!allowed$)"' -F '{"time":"%{%Y-%m-%dT%H:%M:%S%z}t","method":"%m","url":"%U%q","status":%s,"waf":{"rule":"%{VCL_Log:waf}x","attack":"%{VCL_Log:waf-attack}x","cwe":"%{VCL_Log:waf-cwe}x","capec":"%{VCL_Log:waf-capec}x","oat":"%{VCL_Log:waf-oat}x","cve":"%{VCL_Log:waf-cve}x","client":"%{VCL_Log:waf-client}x"}}'
```

```json
{"time":"2026-12-15T20:36:54+0000","method":"GET","url":"/?q=%3Cscript%3Ealert(1)","status":400,"waf":{"rule":"query-attack","attack":"attack-xss","cwe":"CWE-79","capec":"CAPEC-63","oat":"","cve":"","client":"192.0.2.10"}}
```

A request that the allow list let through and a later rule blocked has
`allowed` as its rule in the JSON: look it up with `varnishlog`.

Requests that got a 429 from the rate limit:

```
varnishlog -g request -q 'VCL_Log ~ "^waf:" and RespStatus == 429'
```
