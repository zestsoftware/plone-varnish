---
myst:
  html_meta:
    "description": "Block every endpoint of the REST API that you have not named: the Strict policy of plone-varnish."
    "property=og:description": "Block every endpoint of the REST API that you have not named: the Strict policy of plone-varnish."
    "property=og:title": "Open only the endpoints you name"
    "keywords": "Plone, Varnish, plone-varnish, WAF, Strict, REST API, Open only the endpoints you name"
---

# Open only the endpoints you name

By default (the Basic policy), endpoints that your site or an add-on adds to
the REST API work without any setting.  With the Strict policy they get a 404
until you name them in the allow list, on a Volto and on a Classic UI site.
Choose it if you know which endpoints your site has, and can keep that list up
to date.

Commonly used add-ons need no line, with either policy.  Their endpoints are
limited to exactly how the browser uses them: only the methods, parameters and
bodies that the add-on sends from there.  See the list of
{ref}`supported add-ons <protection-addons>`.

Both policies are about endpoints, not about views (`/@@my-view`): those stay
open, also with Strict, and Plone's permissions decide.  Only
{ref}`two views of add-ons <protection-addon-views>` are blocked, by name.

## 1. Find the endpoints of your site

Look for services in your own code and in your add-ons:

```shell
grep -rA8 --include='*.zcml' '<plone:service' src/
```

Leave out the supported add-ons: a line in the allow list would turn their
checks off.

## 2. Add them to the allow list

One line for each in `/etc/varnish/allow/plone.rules`, which Varnish rereads
every 10 seconds ({doc}`false-positives` says how to mount it):

```
^api:@my-search$ -> allow:GET
^api:@my-import$ -> allow-token:POST
```

- `allow` lets everyone in, also visitors.  `allow-token` needs a token or
  login cookie, without one the answer is a 401.
- Name the methods after a `:`, in capitals, without spaces.  Another method
  gets a 405.  Without methods, every method is open.  OPTIONS is always open,
  and HEAD with GET.

An endpoint without `@` in its name (`/++api++/my-service`) looks like a page,
so it can't be named with `api:`.  Give it a name with `@`.

Strict also blocks a path that ends in `/metrics`, on every level: with
collective.prometheus, Plone shows its metrics below every page.  A page of
your site with that name, such as `/research/metrics`, needs a line for its
path, which also matches the REST API:

```
^(/\+\+api\+\+)?/research/metrics/?$ -> allow
```

## 3. Switch to Strict

In the `vcl_init` of your `default.vcl`:

```vcl
sub vcl_init {
    var.global_set("plone_waf_policy", "strict");
}
```

Reload Varnish.  Do this on a test server first.

## 4. See what you missed

Use the site, also as an editor, and look for what is blocked:

```shell
varnishlog -g request -q 'VCL_Log ~ "^waf:(api-|addon:)"'
```

`waf:api-endpoint` is an endpoint without a line in the allow list,
`waf:addon:prometheus` a path that ends in `/metrics`.  What the other
names mean is in {doc}`/reference/security-terms`.

To go back, set the policy to `basic` and reload Varnish.
