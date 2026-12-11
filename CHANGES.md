# Changelog

## 1.3.3 (unreleased)


- Nothing changed yet.


## 1.3.2 (2026-12-11)


- `plone_block_junk` answers more scanners and attacks without Plone.  404 for
  Go's `/debug/pprof`, Jenkins and Hudson, SharePoint and FrontPage
  (`/_vti_bin`, `/_layouts`), Grafana, phpMyAdmin, Adminer, and GraphiQL and
  `/graphql.schema`, each logged as `block_junk:software:<name>`.  400 for
  encoded control characters in the path, such as the line breaks `%0D%0A` of
  header injection, and dots encoded twice before a plain slash
  (`%252e%252e/`) (`block_junk:characters`); for shell commands at the start
  of a parameter value other than `SearchableText` (`|id`, `;wget`, `$(id)`,
  `` `id` ``) (`block_junk:query-attack`); and for SQL delays, `union select`
  and Log4j lookups in the user agent (`block_junk:ua-attack`).  403 for the
  Censys scanner (`block_junk:user-agent`).
- The names of apps in the root are blocked by themselves, with all below
  them, not only with their paths below them: `/jenkins`, `/grafana`,
  `/nacos`, `/umbraco` and `/sitecore` give a 404 unless the site allows the
  software by name (`^software:jenkins$ -> allow`).  Ordinary words and names
  (`/manager`, `/exchange`, `/vpn`, `/debug`, `/hudson`) still need the path
  of the software below them.
- Pages that were blocked by mistake are reachable again: `/telescope…`,
  `/server-information`, `/server-status-…`, `/remote/logins`, `/sdk` (only a
  POST is VMware's API), and `xmlrpc` or `wp-…` at the start of a longer name
  (`/blog/xmlrpc-explained`).
- More attacks get a 400: shell commands `sleep`, `echo`, `expr`, `nc`,
  `python` and `perl` (`;sleep 5`), also after a tab; nested Log4j lookups
  (`${${lower:j}ndi:`, `${::-j}`) in the query string and the user agent;
  template injection `${7*7}` and `#{7*7}`; Shellshock (`() { :; };`) in the
  user agent.


## 1.3.1 (2026-12-09)


- `plone_block_junk` answers the ZMI (`manage`, `manage_main` and the other
  `manage_` methods) and the tools of Plone and system objects of Zope
  (`portal_*`, `acl_users`, `MailHost`, `error_log`, `virtual_hosting`,
  `Control_Panel`, ...) with a 404, also through acquisition below a page
  (`/news/portal_catalog`) (`block_junk:system`), and with a 400 when they are
  reached with `:method` or `:action` in the query string
  (`block_junk:query-system`).  Letters, digits and `_` URL encoded in the
  path or in a parameter name get a 400 (`block_junk:encoded`), so
  `/%70ortal_skins` doesn't get past.  Use the ZMI through the backend
  itself, not through Varnish.  What Classic UI uses on them stays, in the
  root of the site only: the redirect to the login form (`require_login`)
  and the control panels Actions and Configuration Registry, and the
  traceback as text in the Errors control panel
  (`/error_log/getLogEntryAsText?id=<entry>` and nothing else).
  [#25](https://github.com/zestsoftware/plone-varnish/issues/25)
- `plone_volto_recv` answers `/ClassicUI` with a 404
  (`block_junk:classic-ui`), unless the site allows it with
  `var.global_set("plone_classic_ui", "allow");` in its `vcl_init`.  The
  Volto example has that line, set to `"block"`.
  [#25](https://github.com/zestsoftware/plone-varnish/issues/25)
- README: link to the log test, which shows what plone-varnish would block in
  your own access log.


## 1.3.0 (2026-12-08)


- `plone_block_junk` rejects more attacks with a 400: path traversal
  encoded twice (`%252e%252e%252f`) and SQL injection after an apostrophe in
  the path (`block_junk:characters`); and in every parameter but
  `SearchableText` time-based SQL injection that the existing rule missed
  (`sleep(if(1=1,6,0))`, `||pg_sleep(1)`), template injection (`{{7*7}}`,
  `{{groovy}}`) and PHP-CGI argument injection (CVE-2024-4577)
  (`block_junk:query-attack`).  A parameter other than `SearchableText`
  that really holds such text, such as `sleep(8)`, is now rejected too.
- `plone_block_junk` answers requests for other software (WordPress, Tomcat,
  Swagger, routers, ...) with one rule for each, logged as
  `block_junk:software:<name>`.  A site that has WordPress next to Plone
  allows it with `^software:wordpress$ -> allow` in the allow list.
- `plone_block_junk` rejects attacks in the query string: SQL injection,
  scripts, Log4j lookups and control characters in every parameter, path
  traversal and files of the server in every parameter but `SearchableText`.
  For a false positive, `^query:/path$ -> allow` in the allow list skips these
  rules for a path.
- An allow list for false positives of `plone_block_junk`: paths in
  `/etc/varnish/allow/plone.rules` (a regular expression per line, followed
  by `-> allow`) skip the rules on the path.  Varnish rereads the file every
  10 seconds, without a reload.  Mount a directory with it over
  `/etc/varnish/allow/`.  Each blocked request logs the rule that blocked it
  as `block_junk:<rule>`.
  [#21](https://github.com/zestsoftware/plone-varnish/issues/21)
- The image of the latest release is rebuilt when the varnish base image is
  updated, and pushed under the same tags (`1.2.3`, `1.2`, `1`): a nightly
  workflow compares its layers with those of the base image.  Pin a digest
  to get these updates from Renovate or Dependabot.
  [#13](https://github.com/zestsoftware/plone-varnish/issues/13)


## 1.2.3 (2026-12-04)


- `matomoaitracker.vcl` of collective.matomoaitracker 1.1.0: requests of AI
  agents that browse with a real browser are logged as `agent`, by their
  `Signature-Agent` header (Web Bot Auth) or an `Agent-NovaAct` User-Agent.
  Use the add-on, its shipper and varnishncsa images of 1.1.0.
  [#18](https://github.com/zestsoftware/plone-varnish/issues/18)


## 1.2.2 (2026-12-03)


- `plone_block_junk` answers more scanners and requests that crash Plone:
  a user agent cut off after `AppleWebKit/537.36` (403), `b_start` given
  more than once or as a list and a `sort_on` that is not an index name
  (400), segments starting with an encoded dot (`/%2Egit/`), `.axd`,
  `.tfstate.backup`, Postman collections, and in the root the runtime
  configuration of JavaScript apps, credential files and the APIs of
  container registries, Kubernetes, Magento, Yii debug and IPFS (404).
  [#16](https://github.com/zestsoftware/plone-varnish/issues/16)


## 1.2.1 (2026-12-03)


- Badges at the top of the README, like in collective.matomoaitracker.
- README: the Matomo AI Tracker setup under its own heading, "Supported
  extensions".
- `csp-reporting.vcl` of plone-csp-reporting 1.0.0, for sites that collect
  the Content-Security-Policy reports of browsers: it passes them on and lets
  each client send at most 20 a minute.  `make update-csp-reporting
  VERSION=<release>` takes it from a release, CI checks it.
  [#14](https://github.com/zestsoftware/plone-varnish/issues/14)


## 1.2.0 (2026-12-03)


- `matomoaitracker.vcl` of collective.matomoaitracker 1.0.0a2, for sites
  that track AI bots in Matomo: `include "matomoaitracker.vcl";`, without a
  copy in each site.  The release is in the image label
  `io.github.collective.matomoaitracker.version`.
  [#11](https://github.com/zestsoftware/plone-varnish/issues/11)


## 1.1.3 (2026-11-30)


- Sitemaps are cached for an hour for anonymous visitors: `sitemap.xml.gz`
  (Classic, also with `?page=N`, and Volto), Volto's `sitemapN.xml.gz` and
  `sitemap-index.xml`, at the root and in language folders.  Plone and Volto
  send them without `Cache-Control`, so each request was a full catalog dump
  in Plone.  A PURGE of a page doesn't reach them.
  [#9](https://github.com/zestsoftware/plone-varnish/issues/9)


## 1.1.2 (2026-11-29)


- A plain text 404 is not cached: that is the 404 of a proxy without a route
  for the site yet, like Traefik during a deploy or a restart until the site
  is healthy.  Cached for 5 minutes, it kept the site "not found" after it
  was up.  Plone's and Volto's 404s are never plain text; Plone's are still
  cached.
  [#7](https://github.com/zestsoftware/plone-varnish/issues/7)


## 1.1.1 (2026-11-29)


- Multilingual Volto sites: pages and `/++api++` requests in a language
  folder can be cached.  For anonymous visitors `plone_volto_recv` removes
  the `I18N_LANGUAGE` cookie where the first path segment is a language, and
  `plone_volto_backend_response` removes Volto's `Set-Cookie: I18N_LANGUAGE`
  from such pages; the URL decides their language.  Other cookies are kept.
  [#3](https://github.com/zestsoftware/plone-varnish/issues/3)


## 1.1.0 (2026-11-26)

- Neutral names, so that any Plone project (and cookieplone) can use it: the
  subroutines are `plone_*` instead of `zest_*`, the ACLs `plone_proxies` and
  `plone_purge`, and the includes are in `/etc/varnish/plone/` instead of
  `/etc/varnish/zest/`.  Rename them in your `default.vcl`.
- MIT License instead of GPL-2.0, like cookieplone (`LICENSE.md`).  Added
  `CONTRIBUTORS.md` and `version.txt`, which CI checks against the release
  tag.
- New `plone/caching.vcl`: the caching every Plone site needs, Classic UI and
  Volto, from the VCL of the cookieplone template and of plone.recipe.varnish.
  PURGE bans by URL whatever Host the purger sends; other methods are passed,
  not piped, so they count for the rate limit; anonymous requests with a
  cookie that changes the page are passed.
- New `plone/volto.vcl`: pages that Volto renders, and `/static/`.
- `plone_block_junk` leaves PURGE and BAN to `plone_purge_allowed`: a BAN has a
  regular expression as its URL.
- Examples for Volto (`example/volto/`) and Classic UI (`example/classic/`).
- Images only for releases: no more `main` and `latest` tags.

## 1.0.0 (2026-11-26)

- First version: `zest/client.vcl` (client address from X-Forwarded-For,
  forwarding it, PURGE and BAN only directly) and `zest/protection.vcl`
  (blocking scanners and junk, rate limit), on Varnish 9.1.0.
