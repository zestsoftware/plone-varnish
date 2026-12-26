<div align="center">
    <h1 align="center">plone-varnish</h1>
</div>
<div align="center">

[![Latest version](https://img.shields.io/github/v/tag/zestsoftware/plone-varnish?sort=semver&label=version)](https://github.com/zestsoftware/plone-varnish/tags)
[![Image](https://img.shields.io/badge/image-ghcr.io%2Fzestsoftware%2Fplone--varnish-blue?logo=docker&logoColor=white)](https://github.com/zestsoftware/plone-varnish/pkgs/container/plone-varnish)
[![License](https://img.shields.io/badge/license-MIT-green)](https://github.com/zestsoftware/plone-varnish/blob/main/LICENSE.md)
[![Plone 6](https://img.shields.io/badge/Plone-6-0083BE)](https://plone.org)
[![Classic UI and Volto](https://img.shields.io/badge/Classic%20UI-Volto-0083BE)](https://plone.org)
[![CI](https://github.com/zestsoftware/plone-varnish/actions/workflows/ci.yml/badge.svg)](https://github.com/zestsoftware/plone-varnish/actions/workflows/ci.yml)

</div>

**The first line of defense for your Plone site, right behind the firewall.**

The firewall lets every HTTP request through.  Varnish is the first to look
at what a request asks for, so that is where the bad ones should stop.
plone-varnish answers scanners, scrapers and malformed requests in Varnish
itself, in microseconds, and lets only real visitors through to Plone, from
a cache that knows how Plone works.  For Classic UI and Volto.

In other words: a **WAF for Plone**, a web application firewall with rules
written for Plone itself, plus rate limiting and caching, in the Varnish you
may already run.  No separate firewall product, no generic rule set to tune.

**[Test your own logs first](https://www.zestsoftware.nl/en/test-my-logs):**
choose the access log of your site and see which suspicious requests
plone-varnish would block, and what still gets through.  The test runs in your
browser; your log is not sent anywhere.  Afterwards you can choose to share the
suspicious requests that get through, without IP addresses, so they can become
new rules.

**[What's new](RELEASE_NOTES.md):** what each release changes for your site,
and what you may have to do before you update.

**Defense**

- ✅ **Stops vulnerability scans** (forced browsing, restricted file access).
  `.php`, `wp-login`, `.env`, `.git`,
  `node_modules`, `/etc/passwd` and other system files, private keys, the login pages of other
  software: answered by Varnish, never by Plone.  Of 2,257 scanner requests
  in one day on a production site, Varnish answered 1,753 itself.
- ✅ **Prevents access to management views and internal components** (admin
  interface restriction, attack surface reduction).  The ZMI (`manage_main`)
  and Plone's tools and system objects (`portal_setup`, `acl_users`,
  `MailHost`), where security hotfixes keep closing holes, get a 404, also
  below a page, and a 400 with `:method` in the query string.  Use the ZMI through the
  backend itself.  Volto's `/ClassicUI` is blocked too, unless one line allows
  it.
- ✅ **Blocks WebDAV and XML-RPC** (method enforcement, attack surface
  reduction).  Old ways to change content and call methods from outside, which
  hardly any site uses.  The REST API keeps working, and one line allows them.
- ✅ **Protects the REST API** (attack surface reduction, input validation).
  The endpoints of Volto and of [more than 20 add-ons](https://zestsoftware.github.io/plone-varnish/reference/protection.html#protection-addons)
  take only the methods, queries and bodies that a real Volto 19 or the add-on
  sends; `@system` or `@users` without a token is answered by Varnish.
- ✅ **Works with your own code.**  Views and REST API endpoints that your site
  adds, in Classic UI or Volto, need no setting (the Basic policy).  With the
  Strict policy (positive security model) every endpoint that you have not
  named gets a 404:
  [Open only the endpoints you name](https://zestsoftware.github.io/plone-varnish/how-to-guides/strict-waf.html).
- ✅ **Blocks attacks in the URL** (SQL injection, XSS, path traversal, LFI,
  command and template injection, Log4Shell).  They get a 400, while visitors
  can still search for words such as `union select`.
- ✅ **Rejects requests that crash Plone** (protocol enforcement, input
  validation).  Invalid UTF-8, path traversal, a
  `b_start` that is not one number, and a `sort_on` that is not an index name
  get a 400, not a server error.
- ✅ **Rate limits scrapers** (rate limiting, bot mitigation).  100 backend requests per 10 seconds per
  client, 300 for logged in users.  Cache hits don't count, so real visitors
  never notice.  Logging in, mail from the site, registering, comments and
  full-text search by visitors have a stricter limit of their own, against
  password guessing and spam.
- ✅ **Knows the real client** (IP spoofing protection).  The client address comes only from proxies
  you trust; a forged `X-Forwarded-For` is dropped before Plone sees it.
- ✅ **Locks PURGE and BAN** (access control, IP allowlist).  Accepted only directly from your own
  containers, never from the internet.

For security officers: [Security terms](docs/docs/reference/security-terms.md) maps every rule to
OWASP CRS, CWE and OWASP Automated Threats, and says what is not covered.

**Caching**

- ✅ **Caches Plone right.**  It follows plone.app.caching, never caches logged
  in users, drops tracking cookies, and caches Volto's pages and build.
- ✅ **Purges reliably.**  Plone's purge requests hit, whatever host name they
  are sent with.
- ✅ **Bridges a restart.**  What is in the cache is still served while Plone
  restarts or is slow, also when it has just expired.  With a probe on Plone
  and Volto, a page expired up to a day ago is served while either is down
  (a minute for Volto's pages without `Cache-Control`),
  and what is not in the cache gets a page that the site is temporarily
  unavailable: see
  [Keep the site up while Plone or Volto is down](https://zestsoftware.github.io/plone-varnish/how-to-guides/backend-down.html).
  Text is stored compressed, so about four times as many pages fit in the
  cache.  Your
  [Plone settings](docs/docs/how-to-guides/plone-settings.md) decide which pages are cached.

**Maintenance**

- ✅ **One image, one short file.**  Your site keeps a `default.vcl` of about
  50 lines; better rules reach every site with a new image tag.
- ✅ **Tested with every Plone 6.**  A varnishtest for every rule, and
  examples that run against Plone 6.2 and Volto 19.  An editor's and a
  visitor's work in a browser ran through the rules on Plone 6.0, 6.1 and
  6.2, each with Classic UI and with its Volto (17, 18 and 19): nothing was
  blocked but an upload over the limit.
- ✅ **Actively maintained.**  Zest Software maintains it and keeps the rules
  up to date with what scanners try next.

Please try it on your site and tell us how it goes.  A request that should
have been blocked, a page that should have been cached, a rule that stops a
real visitor: [open an issue](https://github.com/zestsoftware/plone-varnish/issues).

## Try it

Both setups are in [example/](example/), with every line explained:

```
cd example/volto          # or example/classic
docker compose up -d --build
open http://plone.localhost:8090      # 8091 for classic; admin / admin
docker compose down -v
```

Your site keeps a `default.vcl` of about 50 lines that includes the rules:
[Put plone-varnish in front of your site](docs/docs/how-to-guides/set-up.md) has the whole `docker-compose.yml`
and `default.vcl`.

## Documentation

The details are in the [documentation](https://zestsoftware.github.io/plone-varnish/), built with Sphinx from [docs/](docs/) (`make -C docs html`):

- **Tutorials:** [Protect a Plone site on your own machine](https://zestsoftware.github.io/plone-varnish/tutorials/try-the-examples.html).
- **How-to guides:** [Put plone-varnish in front of your site](https://zestsoftware.github.io/plone-varnish/how-to-guides/set-up.html),
  [Configure caching in Plone](https://zestsoftware.github.io/plone-varnish/how-to-guides/plone-settings.html),
  [See what is blocked](https://zestsoftware.github.io/plone-varnish/how-to-guides/blocked-requests.html),
  [Allow what is blocked by mistake](https://zestsoftware.github.io/plone-varnish/how-to-guides/false-positives.html),
  [Open only the endpoints you name](https://zestsoftware.github.io/plone-varnish/how-to-guides/strict-waf.html),
  [Empty the cache after a deploy](https://zestsoftware.github.io/plone-varnish/how-to-guides/deploys.html),
  [Keep the site up while Plone or Volto is down](https://zestsoftware.github.io/plone-varnish/how-to-guides/backend-down.html),
  [Expire only the pages a change affects](https://zestsoftware.github.io/plone-varnish/how-to-guides/cache-labels.html),
  [Track AI bots with Matomo AI Tracker](https://zestsoftware.github.io/plone-varnish/how-to-guides/matomo-ai-tracker.html),
  [Collect CSP reports](https://zestsoftware.github.io/plone-varnish/how-to-guides/csp-reporting.html),
  [Test changes to the rules](https://zestsoftware.github.io/plone-varnish/how-to-guides/develop.html) and [Make a release](https://zestsoftware.github.io/plone-varnish/how-to-guides/release.html).
- **Concepts:** [About the path of a request](https://zestsoftware.github.io/plone-varnish/concepts/request-flow.html),
  [A purging strategy for Plone and Volto](https://zestsoftware.github.io/plone-varnish/concepts/purging-strategy.html) and
  [How URLs in Plone relate to each other](https://zestsoftware.github.io/plone-varnish/concepts/url-relations.html).
- **Reference:** the includes [`plone/client.vcl`](https://zestsoftware.github.io/plone-varnish/reference/client.html),
  [`plone/protection.vcl`](https://zestsoftware.github.io/plone-varnish/reference/protection.html),
  [`plone/caching.vcl`](https://zestsoftware.github.io/plone-varnish/reference/caching.html),
  [`plone/volto.vcl`](https://zestsoftware.github.io/plone-varnish/reference/volto.html),
  [`plone/cache-groups.vcl`](https://zestsoftware.github.io/plone-varnish/reference/cache-groups.html) and
  [`plone/unavailable.vcl`](https://zestsoftware.github.io/plone-varnish/reference/unavailable.html);
  [Security terms](https://zestsoftware.github.io/plone-varnish/reference/security-terms.html) and
  [The image](https://zestsoftware.github.io/plone-varnish/reference/image.html).

## License

MIT, see [LICENSE.md](LICENSE.md).  `plone/caching.vcl` is based on the VCL of
the cookieplone templates (MIT) and plone.recipe.varnish (BSD).
