---
myst:
  html_meta:
    "description": "The allow list of plone-varnish: paths, other software, query strings and REST API endpoints."
    "property=og:description": "The allow list of plone-varnish: paths, other software, query strings and REST API endpoints."
    "property=og:title": "Allow what is blocked by mistake"
    "keywords": "Plone, Varnish, plone-varnish, Allow what is blocked by mistake"
---

# Allow what is blocked by mistake

For a false positive, such as an uploaded `backup.zip` in the root, put the
path in the allow list `/etc/varnish/allow/plone.rules`.  Varnish rereads
it every 10 seconds, without a reload or restart.  A path that matches
skips the rules on the path (`characters`, `not-a-url`, `scan`,
`scan-root`, `software`); the other rules still apply, also `system` and
`encoded` on the path.  One regular expression per line, matched
against the path without the query string, followed by `-> allow`:

```
(?i)^/backup\.zip$ -> allow
^/projects/2026,q1,q2,q3$ -> allow
```

A site that has one of the other software next to Plone, behind this
Varnish, allows it by name.  All its paths then skip the rules on the path,
also `system` and `encoded`, so `/wordpress/index.php` works too:

```
^software:wordpress$ -> allow
```

A page of the Plone site that only looks like other software, such as
`/jenkins`, is allowed by its path instead, so that the ZMI stays blocked
below it:

```
^/jenkins(/|$) -> allow
```

WebDAV and XML-RPC have a name too, for a site that needs them:

```
^software:webdav$ -> allow
^software:xmlrpc$ -> allow
```

For a false positive of `query-attack`, `query-files` or `query-encoded`,
put `query:` before the path.  This skips those three only: `query-system`,
`query-catalog`, `b_start`, `sort_on` and the rules on the path still
apply:

```
^query:/formulas$ -> allow
```

An endpoint of the REST API that Volto doesn't use, for an add-on or for
another client, by its name with `api:` before it.  It then takes every
method, also without a token:

```
^api:@submit-form$ -> allow
^api:@tus-upload$ -> allow
```

- No comments: a line that is not `<regexp> -> <value>`, or a regular
  expression that does not compile, makes Varnish ignore the whole file
  and keep the list it had, with a `VCL_Error` in `varnishlog`.  An empty
  file allows nothing.
- Mount a directory over `/etc/varnish/allow/`, not the file itself
  (`./varnish-allow:/etc/varnish/allow:ro`): editors save a file by
  replacing it, and a bind mount of a file keeps showing the old one.  On
  a Swarm, use a bind mount too: a Swarm config can't change.
- A file that is removed leaves the last list in place: empty it instead.
- An allowed request logs `waf:allowed`.
