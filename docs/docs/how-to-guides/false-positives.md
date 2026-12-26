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
`scan-root`, `software`, `addon`); the other rules still apply, also `utf-8`,
`dot-segment`, `system` and `encoded` on the path.  One regular expression per line, matched
against the path without the query string, followed by `-> allow`:

```
(?i)^/backup\.zip$ -> allow
^/projects/2026,q1,q2,q3$ -> allow
```

A site that has one of the other software next to Plone, behind this
Varnish, allows it by name.  All its paths then skip the rules on the path,
also `system` and `encoded`, so `/wordpress/index.php` works too.  `utf-8`
and `dot-segment` still apply: a `..` in its path gets a 400.

```
^software:wordpress$ -> allow
```

A page of the Plone site that only looks like other software, such as
`/jenkins`, is allowed by its path instead, so that the ZMI stays blocked
below it:

```
^/jenkins(/|$) -> allow
```

A page `/metrics` in the root needs a line that also matches the REST API,
where Volto gets the page:

```
^(/\+\+api\+\+)?/metrics/?$ -> allow
```

With the Strict policy, a page `metrics` below another page needs a line too:
see {doc}`strict-waf`.

The {ref}`views of add-ons that are blocked <protection-addon-views>` have a
name too, for a site that needs one from outside:

```
^addon:prometheus$ -> allow
```

WebDAV and XML-RPC have a name too, for a site that needs them:

```
^software:webdav$ -> allow
^software:xmlrpc$ -> allow
```

For a false positive of `query-attack`, `query-files` or `query-encoded`,
put `query:` before the path.  This skips those three only: `query-system`,
`query-catalog`, `b_start`, `sort_on` and the rules on the path still
apply, and so does `query-encoded` in the value of a sort parameter
(`sort_on`, `sort-on`, `sort_order`, ...) or a criterion (`query.i:records`,
`query.v:records`, ...), where it would hide the value from them:

```
^query:/formulas$ -> allow
```

Endpoints of the REST API that your site or an add-on adds need no line,
unless the site uses the Strict policy ({doc}`strict-waf`).  A line with
`api:` before the name of the endpoint is for that policy, to turn off the
checks on an endpoint of Volto or of a supported add-on (your site has one of
its own with the same name), or to limit an endpoint, as below.  With `allow`
it takes every method, also without a token:

```
^api:@tus-upload$ -> allow
```

Better, name the methods it needs after `allow:`, in capitals, without
spaces.  Another method gets a 405 (`waf:api-method`).  OPTIONS, the
preflight of CORS, is always open, and HEAD with GET:

```
^api:@tus-upload$ -> allow:POST,PATCH,HEAD
```

An endpoint that only editors use takes `allow-token` instead of `allow`,
also with methods.  A request without a token or login cookie then gets a
401 (`waf:api-anonymous`), as for Volto's endpoints; OPTIONS is still open.
Varnish doesn't check the token or cookie, Plone does.
Keep `allow` for an endpoint that visitors call, such as a login endpoint:

```
^api:@tus-upload$ -> allow-token:POST,PATCH,HEAD
^api:@my-editor-endpoint$ -> allow-token
```

Methods and `allow-token` are for `api:` lines only.  A path, `software:`,
`addon:` or `query:` line takes `allow` and nothing else: with `allow:GET` or
`allow-token` it allows nothing.

The endpoints of the add-ons in {ref}`protection-addons` (the form block,
single sign-on in Volto, collective.taxonomy, the add-ons of the EEA and
others) need no line: they are open by default, with checks on their
methods, query and body.  Remove a line for them from before
(`^api:@login-oidc$ -> allow`): a line in the allow list turns off those
checks, also the token that an endpoint for editors needs.

A site where users log in with their email address puts that address in the
path of some calls, such as a password reset.  An address in a domain whose
ending is also a file extension that scanners look for (`.inc`, `.tf`) gets a
404 (`scan`):

```
^/\+\+api\+\+/@users/[^/]+@ -> allow
```

A script that logs in with HTTP Basic authentication and gets ten 401s in a
minute (pages it may not see) is taken for a password guesser: its Basic
requests get a 429 until the minute is over.  Give it a token instead
(`@login`), or let it ask only what it may see.

The allow list does not help for the rules on a body: a page with a text that
starts with `allowedRolesAndUsers` (a title, or the word formatted as code)
can't be saved through the REST API.  Write it another way.  Nor for the rate
limits: set a limit that is too low for your site in `vcl_init` instead
(`plone_ratelimit_form`, see {doc}`set-up`).

- No comments: a line that is not `<regexp> -> <value>`, or a regular
  expression that does not compile, makes Varnish ignore the whole file
  and keep the list it had, with a `VCL_Error` in `varnishlog`.  An empty
  file allows nothing.
- Mount a directory over `/etc/varnish/allow/`, not the file itself
  (`./varnish-allow:/etc/varnish/allow:ro`): editors save a file by
  replacing it, and a bind mount of a file keeps showing the old one.  On
  a Swarm, use a bind mount too, or a Swarm config with a new name for
  each version of the file (it can't change), as for the VCL.
- A file that is removed leaves the last list in place: empty it instead.
- An allowed request logs `waf:allowed`.

## Get your add-on supported without a line

If you develop an add-on, it can be supported by default, as the add-ons in
{ref}`protection-addons`: every site then gets the checks on its methods, query
and body, and one with the Strict policy needs no line in the allow list.  Open an issue at
[zestsoftware/plone-varnish](https://github.com/zestsoftware/plone-varnish/issues/new)
with:

- The add-on and its client (the Volto add-on, or the JavaScript in Classic
  UI), with their versions and links to their source.
- Each endpoint (`@my-endpoint`) and its methods, or each view outside the
  REST API, such as one on a plugin in `acl_users`.
- Who calls each one: visitors, or only users who are logged in (a token or
  login cookie).
- The query parameters of each endpoint: their names, whether one may come
  more than once, and the values of those that are a number, a flag or a
  fixed choice.
- The body of each call: its `Content-Type` (JSON, or a file in
  `multipart/form-data`), the keys at the top of the JSON and what their
  values are (text, or any JSON), and how big it can get (an upload, an
  image in base64).
- Which calls send mail, log in, or cost a lot (a call to another service
  or an AI model), for the rate limits.
- If you can, the calls as the client sends them: from the network tab of
  the browser, or the `waf:` lines of the blocked requests in `varnishlog`.
  Remove tokens, cookies and personal data first.
