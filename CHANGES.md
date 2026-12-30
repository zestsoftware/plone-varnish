# Changelog

The technical list of changes, for maintainers.  What a release means for a
site, in plain terms, is in [RELEASE_NOTES.md](RELEASE_NOTES.md).  New entries
are news fragments in `news/`, see
[Make a release](docs/docs/how-to-guides/release.md).

<!-- towncrier release notes start -->

## 2.1.3 (2026-12-30)

### Added

- More scanner requests get a 404 or a 400, from 20 days of the logs of zestsoftware.nl. Anywhere in the site: key and credential files of mail, payment and cloud services (`sendgrid.json`, `mailgun.json`, `stripe-keys.json`, `sftp-config.json`, `env.json`, Google service accounts), private keys below `/ssl`, `/certs` or `/private`, backups in folders (`/backup/backup.zip`, `/old/backup.zip`) and `.wpress` files of All-in-One WP Migration, the files of a Node or PHP project below the root (`/app/package.json`, `/vendor/composer/installed.json`) and the ALFA webshell (`waf:scan`). Other software: Java's `WEB-INF` and `META-INF` (`waf:software:tomcat`), Go's `/debug/vars` (`waf:software:pprof`), `/redfish/v1` of server management controllers (`waf:software:redfish`) and Spring Cloud Config's `/config-server` (`waf:software:spring`). In every parameter but `SearchableText`, the cloud metadata address (`?url=http://169.254.169.254/latest/meta-data/`, also in `[::ffff:...]`, after `user@` or as a number, `metadata.google.internal`, `100.100.100.200`) and `gopher://` or `dict://` URLs get a 400 (`waf:query-ssrf`): these server-side request forgery probes got a 200. ([#167](https://github.com/zestsoftware/plone-varnish/issues/167))
- A setting closes the logins: `var.global_set("plone_allow_login_from", "internal")` in the site's `vcl_init` refuses every way Plone and Zope take a password or a session for requests through `plone_proxies`, while requests straight to Varnish (internal network, VPN) can still log in; with `backend` logins only work on Plone itself, around Varnish. The login forms of Classic UI, password reset and registration, `acl_users` and the login endpoints of the REST API get a 404, an `Authorization` header, `__ac_name`/`__ac_password` and a JSON login and password a 403 (`waf:login-off`), and the cookies `__ac` and `auth_token` are removed. Each site no longer writes its own VCL for it, and none of the ways in is missed. ([#169](https://github.com/zestsoftware/plone-varnish/issues/169))

### Fixed

- Error pages of Varnish itself (blocks, rate limits, "Not found", refused PURGE or BAN) get `Cache-Control: no-store, private`. A caching proxy in front of plone-varnish stored the "403 Forbidden" of a blocked scanner for the home page and served it to every visitor. ([#165](https://github.com/zestsoftware/plone-varnish/issues/165))

### Documentation

- The "Latest version" badge in the README comes from badgen.net: GitHub showed it as a broken image, because shields.io took longer to answer than GitHub's image proxy waits.


## 2.1.2 (2026-12-26)

### Breaking changes

- The SSL manager of Palo Alto GlobalProtect, `/sslmgr` in the root with all below it, gets a 404 (`waf:software:vpn`): VPN scanners probe it for CVE-2019-1579. A site with a page `/sslmgr` in the root allows its path before it updates (`^/sslmgr(/|$) -> allow`), and a site with GlobalProtect behind this Varnish allows the software (`^software:vpn$ -> allow`). More attacks get a 400. In every parameter but `SearchableText` (`waf:query-attack`): XSS without a tag, an event handler that calls something (`onload=alert(`, `"onmouseover="alert(`) or `alert(document.domain)`, also encoded twice; and `union select` with a tab, a line break or an encoded comment between the words (`UNION%09SELECT%09*`, `%2f**%2funion%2f**%2fselect`). `/etc/shadow`, `/etc/hosts` and `/etc/group` in a parameter (`waf:query-files`), as `/etc/passwd` already was. In the path (`waf:characters`): `/etc/shadow` and `/etc/hosts`, an event handler or `alert(document.domain)` with a call (`help'onmouseover=alert(document.domain)`), and a shell command after a semicolon or `$(` (`%3Bcurl%20...`, `;cat/`). ([#129](https://github.com/zestsoftware/plone-varnish/issues/129))

### Fixed

- More scanner paths get a 404, from a scan that got 315 requests past 2.1.1. Anywhere: copies of server-side files (`index.php.txt`, `database.sql.gz`), `.conf` and `.cnf`, SQLite databases, Django settings packages, key files, `web.config`, `htpasswd`, `kubeconfig` and rotated logs. In the root: compressed files but the sitemaps, cloud credentials, shell scripts, `settings.js` and source maps, and code below `/config/`. And other software: Roundcube (also `?_task=`), the WordPress parameters `rest_route`, `postie` and `em_ajax` on any path, `wp-config`, Cisco `+CSCOT+` and Citrix `/vpns/`, more of Elasticsearch and CouchDB, Consul, MinIO and S3 (`?list-type=2`), Jenkins' `/systemInfo`, and the debug endpoints of Symfony, Laravel, Jolokia, Spring, Sidekiq and Rails. ([#131](https://github.com/zestsoftware/plone-varnish/issues/131))
- A `Content-Type` with a byte above `7F` gets a 415 (`waf:body-type`). Zope strips the bytes `A0` (no-break space) and `85` (next line) from the type, as Python does, so a form sent as `application/x-www-form-urlencoded\xa0` or `multipart/form-data\xa0` was read by Zope while every rule for the body skipped it: `:method` and `:action`, the security filter of the catalog, the virtual patches for `sort_on`, and the count of `ratelimit-login`. Browsers and HTTP libraries send the type in ASCII. ([#135](https://github.com/zestsoftware/plone-varnish/issues/135))
- Five ways to get a multipart form past the rules for the body are closed. A boundary that the rules can't check as Zope reads it gets a 400 (`waf:body-multipart`) instead of being left to Zope: a backslash or a byte outside printable ASCII, a second `boundary` parameter, or a quote in front of it (`boundary=a; x="; boundary=b"`). With such a boundary, a part header like `Content-Disposition\x1c:` with `:method` got through. The field rules for `sort_on`, the operators, `SearchableText` and the login count now also find `name = "x"`, with spaces around the `=`, which Zope reads too. `allowedRolesAndUsers` at the start of a part's value gets a 400 (`waf:body-catalog`), as in an urlencoded form. And a part's own charset other than UTF-8, ASCII or Latin-1 gets a 415 (`waf:body-charset`): Zope decodes the part's value with it, so `Title` in cp037 got past `sort_on-text`. ([#136](https://github.com/zestsoftware/plone-varnish/issues/136))
- A login key in a JSON body no longer takes a request out of the limit of its endpoint. `"login"` and `"password"` in the body of `POST @users` or `@submit-form` made it count for the login limit only, so `"login": "x"` added to each request got past `users` and `form`; it now counts for both, and either one gives the 429. And a JSON body with a login and password now counts for the login limit with every method but `GET`, also `OPTIONS`: the JWT login of plone.restapi reads it whatever the method, and only `POST`, `PUT`, `PATCH` and `DELETE` were read. ([#137](https://github.com/zestsoftware/plone-varnish/issues/137))
- An API URL of 7000 to 8192 characters no longer gets a 503 (`VCL failed`, out of workspace) in the full flow of `example/`. The rules made fewer copies of the query string: the decoding of `%3A` in `plone_block_api_query` is one `set`, `plone_ratelimit` reads the query string in `req.url` instead of copying it, and the check for a service name (`api-service`) copies the URL only when such a name is in it. Up to 8192 characters it now fits with the headers of a browser and 2 KB of cookies. A URL made for the most copies (`SearchableText` and every name with `%3A`) fits up to about 7000 characters; a longer one gets a 503 and doesn't reach Plone. ([#138](https://github.com/zestsoftware/plone-varnish/issues/138))
- A body that makes a regular expression fail no longer gets past the virtual patches. `bodyaccess.rematch_req_body` gives -1 on an error (match limit, JIT stack), and the rules `sort_on-text`, `sort-param`, `operator` and `SearchableText` for a form in the body, and `sort_on-text`, `sort-param`, `search-length` and `api-batch` for JSON, let that through: a multipart part `sort_on:tokens` of 8000 times `x` and then ` Title` got to Zope, which sorts on Title. These rules now block on an error, as the others already did; only the signals for the limits (a login, `nomail`, a full-text search) still need a real match. The rule for `sort_on:tokens` in multipart no longer checks for the boundary at each character, and finds such a value of 100000 characters. ([#139](https://github.com/zestsoftware/plone-varnish/issues/139))
- An allow-list line `query:<path>` no longer lets an encoded value past `query-catalog` and the virtual patches for sorting. It switches off `query-encoded`, which is what keeps an encoded letter from hiding a value from them: on such a path `query.i:records=%61llowedRolesAndUsers_range` (the request of the 20261215 hotfix), `sort_on:list=%54itle` and `query.i:records=sort-%6Fn` got through. An encoded letter, digit or `_` in the value of a sort parameter or a `query.*` criterion now gets the 400 of `query-encoded` before the allow list is read; in every other parameter `query:` still switches it off. ([#140](https://github.com/zestsoftware/plone-varnish/issues/140))
- Shell commands in the query string and the path are found with whatever follows their name, if it is no letter, digit or `_`: `;wget${IFS}http://x` and `|id>/tmp/x` got through, because the name had to be followed by a space, a separator or the end. And a run of one character after the start of a pattern (`'` and 1100 `+`, `/etc` and 1500 `/`, `/portal_` and 8000 letters, `%` and `25` repeated in the path, `"b_size"` and spaces in the query of `@querystring-search`) no longer gives a 503 from the JIT stack or `pcre2_match_limit`, without a `waf:` line: those repeats no longer backtrack. ([#141](https://github.com/zestsoftware/plone-varnish/issues/141))
- Two false positives of real sites. A CORS preflight with a query string (`OPTIONS /++api++/@search?SearchableText=x` with `Origin` and `Access-Control-Request-Method`) got a 400 `api-query`: a browser sends the preflight to the URL of the request, and the parameters of an API call were checked for it too. And with `querystringSearchGet` on, a visitor's search for `sleep(5)`, `../../etc/passwd`, `/etc/hosts` or `allowedRolesAndUsers` in Volto's search block got a 400 (`query-attack`, `query-files`, `query-catalog`): the text of a criterion `SearchableText` in the query of GET `@querystring-search` is now left to search-length, as `SearchableText` in the query string already was. ([#142](https://github.com/zestsoftware/plone-varnish/issues/142))
- A repeated `Content-Type`, `Range` or `Accept` header is read joined with ", ", as the WSGI server passes it to Zope: an XML-RPC call with `Content-Type: text/plain` before `Content-Type: text/xml` got through, and so did `Range: bytes=0-` followed by `Range: 0-,0-,0-` on a pass. And WebDAV methods are only let through for JSON when `Accept` has `application/json` as its only media type, case-sensitive, as plone.rest decides: `DELETE` with `Accept: application/json, text/html` reached Zope's WebDAV, not the REST API. ([#143](https://github.com/zestsoftware/plone-varnish/issues/143))
- A dot segment in the path (`.` or `..`, also as `%2e`, and after a `%2f`) gets a 400 (`waf:dot-segment`) before the allow list is read. Zope resolves them itself, so an allowed software or path let anything through after one: `/umbraco/../portal_catalog/manage_main` with `^software:umbraco$`, and `/reports/../metrics` or `/reports/../.env` with `^/reports/`. Browsers and HTTP libraries remove dot segments before they send a URL. A dot segment in the query string keeps its answer. ([#144](https://github.com/zestsoftware/plone-varnish/issues/144))
- The depth of JSON and its encoding (UTF-16, UTF-32) are checked in every `application/json` body, on any path: the JWT login of plone.restapi parses it, and a body nested deeper than Python's `json` can read gives a server error in Plone (`RecursionError`: at about 10000 levels with Python 3.12 and 3.13, 1000 with 3.11), from 10 KB of `[` posted to any page. body-depth now also counts arrays and objects with keys, text or numbers before the next one (`[0,[0,`, `{"a":0,"b":{`), which got through on the REST API too. And an urlencoded body on the REST API gets the rules for JSON as well as those for forms: plone.restapi reads it as JSON, and `{"q":"\u0061llowedRolesAndUsers"}` as urlencoded got through to an endpoint in the allow list. ([#145](https://github.com/zestsoftware/plone-varnish/issues/145))
- body-depth counts the levels of JSON as Python reads them, also with closed arrays and objects between the levels: `[[],` 20000 times (80 KB) got through, while Python 3.12 and 3.13 give a `RecursionError`, a server error in Plone, at about 10000 levels (3.11 at about 1000). The rule reads the body from its start (or a line, for the field data of a multipart form), and blocks at 100 levels, as before. ([#160](https://github.com/zestsoftware/plone-varnish/issues/160))

### Internal

- `tests/block_junk.vtc` client c1, the must-pass requests that the log-candidates bot also reads as its list of legitimate requests, now holds only requests that real clients send, grouped by the rule they are next to. 52 made-up requests that no client sends are gone, and 27 attack-like ones are no longer must-pass, so the bot can propose rules that block them. The searches with attack text stay: a visitor may search for anything. ([#132](https://github.com/zestsoftware/plone-varnish/issues/132))
- The long requests of the tests, which check that no pattern makes the VCL fail on a long URL or form, now expect no 5xx instead of a 200: no client sends them, and a 200 forbade every rule that would block one with a 400. In `tests/long_urls.vtc` they have a client of their own, with a comment per request on the pattern it stresses; the long requests of `tests/search_length.vtc` and the multipart limit tests stay where they are, under the policy and backend of their own file. ([#133](https://github.com/zestsoftware/plone-varnish/issues/133))
- The must-pass requests of the other test files hold only requests that real clients send: 104 made-up requests that no client sends are gone, and 89 attack-like ones are no longer must-pass. Requests that test a counter or a signal stay, also when they look like attacks (`ratelimit_review.vtc`, `websocket.vtc`, the forged rule headers of `waf_policy.vtc`, the overlapping ranges of `protocol.vtc`). ([#134](https://github.com/zestsoftware/plone-varnish/issues/134))
- `plone/protection.vcl` is split into files per part of the request in `plone/waf/`, which it includes: `junk.vcl`, `path.vcl`, `api.vcl`, `query.vcl`, `body.vcl` and `ratelimit.vcl`. The rules and their comments are unchanged, and a site still includes only `plone/protection.vcl`. ([#163](https://github.com/zestsoftware/plone-varnish/issues/163))


## 2.1.1 (2026-12-24)

### Added

- The newest final release is also published as `:latest`, at a release and after the nightly rebuild. That tag was a build of `main` from before 1.1.0. It moves to a new major version too, so keep a site on `:2` or a pinned release. ([#121](https://github.com/zestsoftware/plone-varnish/issues/121))
- Searches that give a server error in every current Plone release get a 400 from Varnish, until the fixes upstream are released (virtual patches): `sort_on` on a text index (`Title`, `Description`, `SearchableText`; `waf:sort_on-text`), an `<index>.operator` other than `and` or `or` (`waf:operator`), and `SearchableText` more than once or as a list or record (`waf:SearchableText`), in the query string and in a form in the body; and in `@querystring-search` a `query` that is no list of criteria (`waf:querystring-query`) or a criterion value that its operation can't use (`waf:querystring-value`). Plone and Volto never send them. ([#123](https://github.com/zestsoftware/plone-varnish/issues/123))
- More sort parameters that give a server error in Plone get a 400 from Varnish (`waf:sort-param`, a virtual patch): ZCatalog's other spelling `sort-on`, `sort-order` and `sort-limit`, which `@search` passes to the catalog and the catalog reads before `sort_on`; `sort_order` or `sort_limit` with a converter or a record (`sort_order:list:int=1`); and a criterion on a sort parameter (`"i": "sort-on"` in `@querystring-search`, `query.i:records=sort-on` in Classic UI's querybuilder views). In the query string, in a form in the body and in the JSON of `@querystring-search`. A `sort_limit` that is not a number gets a 400 in the REST API (`waf:api-query`). Plone and Volto never send them. ([#127](https://github.com/zestsoftware/plone-varnish/issues/127))

### Fixed

- A long search text no longer makes the VCL fail. A URL longer than 8192 characters gets a 414 (`waf:url-length`), as in Apache and nginx; before, from about 6000 characters of search text, the copies of the query string ran out of `workspace_client` (a 500) or a regular expression reached `pcre2_match_limit` (a 503). Search text longer than 500 characters gets a 400 (`waf:search-length`), in the query string and in `@querystring-search`. The virtual patches of issue 123 also no longer reach `pcre2_match_limit` for a long query of GET, and the converters in their names may have a digit or `-` (`sort_on:utf8:ustring=Title`), as Zope reads them. ([#125](https://github.com/zestsoftware/plone-varnish/issues/125))


## 2.1.0 (2026-12-23)

### Added

- The LeakIX scanner (`l9scan`, `l9explore`, `l9tcpid`), which looks for exposed files and services, gets a 403 (`waf:user-agent`), as the other scanners that name themselves in the `User-Agent`. ([#101](https://github.com/zestsoftware/plone-varnish/issues/101))
- A multipart form that Zope can't read gets a 400 from Varnish. Before, it reached Plone, which logged a `BadRequest` or a server error in the error tracker. Three rules: `waf:body-multipart` (no `boundary` or no body, the first boundary not at the start of the body or right after a CRLF, or something else than a CRLF after a boundary), `waf:body-multipart-header` (a part without `Content-Disposition: form-data`, or with headers that Zope refuses, such as a file name that is not UTF-8) and `waf:body-multipart-end` (a form that is cut off). `protection.vcl` now also needs the module `rers` (vmod_rers), which is in the official Varnish image. ([#102](https://github.com/zestsoftware/plone-varnish/issues/102))
- A `User-Agent` with `Chrome/` right after `AppleWebKit/<version>` gets a 403 (`waf:user-agent`), as one that ends there already did. Chrome and the browsers based on it always send `(KHTML, like Gecko)` in between; a spam bot that posts to contact forms leaves it out, and its forms reached Plone. ([#105](https://github.com/zestsoftware/plone-varnish/issues/105))
- Three kinds of requests that no visitor, editor or Volto sends no longer reach Plone, where they gave server errors. `OPTIONS` outside the REST API gets a 405 (`waf:webdav`), unless it is a CORS preflight (with `Origin` and `Access-Control-Request-Method`): Zope handles it as WebDAV. `^software:webdav$ -> allow` allows it. A load balancer that checks the site with a plain `OPTIONS` must use `GET` or `HEAD`. A path with a segment that is only `*` or `%2A` gets a 404 (`waf:not-a-url`). And a request with a `Next-Action` header, the React2Shell exploit for Next.js (CVE-2025-55182), gets a 400 (`waf:header-attack`). ([#106](https://github.com/zestsoftware/plone-varnish/issues/106))
- A request with a `Referer` that is only a host name (`example.com`) gets a 403 (`waf:referer`). Browsers always send a URL with a scheme; a scanner that looks for open directories such as `/images/` sends this, and gave a server error in Classic UI. ([#108](https://github.com/zestsoftware/plone-varnish/issues/108))
- `PATCH` outside the REST API (`/++api++`, or a request with `Accept: application/json`) gets a 405 (`waf:webdav`), as `PUT`, `DELETE` and `OPTIONS` already did. Zope handles it as WebDAV, with a server error on a view; only a scanner sends it. `^software:webdav$ -> allow` allows it. ([#112](https://github.com/zestsoftware/plone-varnish/issues/112))
- The metrics of Prometheus get a 404 (`waf:addon:prometheus`): `/metrics` in the root, also below `/++api++`, and `@@metrics` and `++view++metrics` anywhere. collective.prometheus shows them to everyone, and they tell an attacker which URLs cost the most. Prometheus must read them directly from the backend, not through Varnish; `^addon:prometheus$ -> allow` opens them again. A site with a page `/metrics` in the root allows it with `^(/\+\+api\+\+)?/metrics/?$ -> allow`. `/news/metrics` can be a page too: it is open with the policy `basic`, where a site with the add-on still shows its metrics, and gets a 404 with `strict`. To block it there too, set `plone_waf_policy` to `strict`. ([#113](https://github.com/zestsoftware/plone-varnish/issues/113))
- The view `captcha-verify` of eea.kitkat gets a 404 (`waf:addon:kitkat`), with and without `@@`, anywhere in the site. It does the same as the endpoint `POST @captchaverify`, but without the checks on it: anyone could let Plone call the captcha service. The form of volto-redmine-helpdesk uses the endpoint, which stays open. `^addon:kitkat$ -> allow` opens the view again. ([#117](https://github.com/zestsoftware/plone-varnish/issues/117))
- The views `metrics` and `captcha-verify` of add-ons are also blocked with a `/.` at the end, and when a parameter names them: `/?metrics:method=1` in the query string, or a field with `:action` in a form, which Zope publishes as the view, gets a 400 (`waf:query-system`, `waf:body-system`). They have names of their own in the log and the allow list, `addon:prometheus` and `addon:kitkat`, as `software:` is for software that is not Plone. ([#119](https://github.com/zestsoftware/plone-varnish/issues/119))
- Two policies for the endpoints that a site or an add-on adds to the REST API, `plone_waf_policy` in `vcl_init`. `basic`, the default, lets them through, on Volto and Classic UI sites, for every method, query and body, also for visitors: Plone's permissions decide. Before, they got a 404 (`waf:api-endpoint`) until they were in the allow list. The same for a service without `@` in its name (`/++api++/my-service`), which looks like a page: with `basic`, a page below `/++api++` is no longer checked for its methods, the names in its query, its body and a token, only for values that give a server error and the 1000 items of a visitor. `strict` is the behavior of 2.0.2. The endpoints of Volto and of the supported add-ons keep their checks with both, and so do the rules that are not about one endpoint. A value that is not `basic` is `strict`.

### Fixed

- A client that sent the header `x-plone-api-keys: login`, which the rules use themselves, could post a login and password in JSON to any path but `@login` without counting for `ratelimit-login`. The header is now removed at the start of `plone_block_junk`.

### Internal

- Docs: building the documentation works with Python 3.13, 3.14 and 3.15, no longer with 3.12, so that its lock file has only docutils 0.23.2, without the XSS and TeX injection of older versions.


## 2.0.2 (2026-12-20)

### Added

- More scans of other software get a 404 (`waf:software:<name>`): the Citrix NetScaler Gateway files `/vpn/js/rdx/` and `/vpn/pluginlist.xml` and the SonicWall login `/sslvpn/Login/Login` (`vpn`), the Exchange Control Panel `/ecp/Current/`, `/ecp/default.flt` and `/ecp/DDI/` (`exchange`), and the Druid login `/druid/login.html` (`druid`). Only these files are matched: `/vpn`, `/sslvpn/login`, `/ecp` and `/druid` stay pages. A test checks that the zgrab scanner (`zgrab/0.x`) gets the 403 of `waf:user-agent`, which already covered it. ([#52](https://github.com/zestsoftware/plone-varnish/issues/52))
- On a multilingual Volto site, the redirect of the root (`/`) to a language folder comes from the cache: once for each value of the `I18N_LANGUAGE` cookie (`x-plone-language`, which the response varies on) and once without it, for 30 seconds like Volto's pages.  Before, every visitor who typed the bare domain waited for Volto.  Volto still gets the cookie; `Set-Cookie: I18N_LANGUAGE` is removed from the redirect.  Only the redirect to the folder of the cookie's language is kept: for a value that is not a language of the site, or on a site that is not multilingual, each request goes to Volto, as before, so the variants of `/` stay as few as the site's languages.  Browsers and caches after Varnish see `Vary: Cookie`. ([#74](https://github.com/zestsoftware/plone-varnish/issues/74))
- The endpoints of the form block (volto-form-block with collective.volto.formsupport) are open by default, as volto-form-block calls them: `POST @submit-form` and `POST @validate-email-address` (collective.volto.otp) also for visitors, `GET @form-data`, `GET @form-data-export` and `DELETE @form-data-clear` with a token; `@validate-email-token` stays blocked. Before, these forms got a 404 (`waf:api-endpoint`), and a site that allowed `^api:@submit-form$` let every method in, also without a token, without the checks below. A form may have the body limit of `plone_block_junk_body` (its attachments come in base64) and only `block_id`, `data`, `attachments` and `captcha` at the top (formsupport also takes `from` and `subject` from there for its mail); `@validate-email-address` only `email` and `uid`, as text (`waf:api-body-keys`), also with a token. Query parameters: only `block_id` for `@form-data` and `@form-data-export` (`waf:api-query`). `@validate-email-address` counts for `ratelimit-mail` (20 an hour, with the contact form and password resets), `@submit-form` for a limit of its own, `ratelimit-form`: 60 an hour, for a registration from one office or school. A site with `^api:@submit-form$` (or another of these) in its allow list removes that line: it keeps these checks off. ([#77](https://github.com/zestsoftware/plone-varnish/issues/77))
- An endpoint of the REST API in the allow list can be limited to the methods it needs: `^api:@tus-upload$ -> allow:POST,PATCH,HEAD`.  Another method gets a 405 (`waf:api-method`); OPTIONS is always open, and HEAD with GET.  A plain `allow` still lets every method in. ([#83](https://github.com/zestsoftware/plone-varnish/issues/83))
- An endpoint of the REST API in the allow list can require a token: `^api:@tus-upload$ -> allow-token`, also with methods (`allow-token:POST,PATCH,HEAD`).  A request without a token (`Authorization`, or the cookie `auth_token` or `__ac`) gets a 401 (`waf:api-anonymous`), as for Volto's endpoints; OPTIONS stays open.  `allow` still takes requests without a token, as a login endpoint needs. ([#84](https://github.com/zestsoftware/plone-varnish/issues/84))
- `GET @inherit` of plone.restapi (the behaviors a page inherits from above it) is open, also for visitors. Volto itself only asks for it as an expander of the content, but volto-eea-website-theme and volto-footer call the endpoint on every page, and got a 404 (`waf:api-endpoint`). Its query may only have `expand.inherit.behaviors`, once, with names of behaviors separated by commas (`waf:api-query`): plone.restapi gives a server error when the parameter comes twice. ([#86](https://github.com/zestsoftware/plone-varnish/issues/86))
- Single sign-on in Volto (volto-authomatic, with pas.plugins.oidc or pas.plugins.authomatic) works without lines in the allow list: `GET` and `POST @login-oidc`, `GET @logout-oidc`, and `GET` and `POST @login-authomatic` are open, also for visitors, with the provider after them. Before, they got a 404 (`waf:api-endpoint`). The POSTs may only have `qs`, `session` and (`@login-authomatic`) `publicUrl`, as text (`waf:api-body-keys`); the GET of `@login-authomatic` only `publicUrl` in its query, once, and the others nothing (`waf:api-query`). A site with `^api:@login-oidc$`, `^api:@logout-oidc$` or `^api:@login-authomatic$` in its allow list removes those lines: they keep these checks off. ([#87](https://github.com/zestsoftware/plone-varnish/issues/87))
- Single sign-on in Classic UI works: the views of pas.plugins.oidc (`login`, `require_login`, `callback`, `logout`, `backchannel-logout`) and of wcs.samlauth (`sls`, `acs`, `slo`, `logout`, `metadata`, `require_login`), with the method they are called with (`POST` for `acs` and `backchannel-logout`, `GET` for the others), right below their plugin in `acl_users`, in the root of the site or of `/ClassicUI`. Before, they got a 404 (`waf:system`). The ZMI of the plugin and `idp_metadata` stay blocked, and so do these names below Plone's own plugins for logging in (`credentials_*`, `session`): `credentials_cookie_auth/login` logs in with the password in the query string. The return from the provider doesn't count for `ratelimit-login`: the provider checks the password, and colleagues behind one address log in there at the start of the day. ([#88](https://github.com/zestsoftware/plone-varnish/issues/88))
- The endpoints of collective.taxonomy are open, so taxonomies can be managed in Volto (volto-taxonomy): `GET @taxonomy` and `@taxonomySchema`, and `POST`, `PATCH` and `DELETE @taxonomy`, with a token only. Before, they got a 404 (`waf:api-endpoint`). The body of `POST` and `PATCH` may be as big as the body limit of the site, as a taxonomy comes with all its terms. ([#89](https://github.com/zestsoftware/plone-varnish/issues/89))
- The endpoints of collective.glossary are open, so volto-slate-glossary shows its tooltips again: `GET @glossary_terms` and `GET @tooltip_terms`, also for visitors, without a query. Before, they got a 404 (`waf:api-endpoint`). ([#90](https://github.com/zestsoftware/plone-varnish/issues/90))
- The settings endpoints of RedTurtle's add-ons collective.volto.dropdownmenu, collective.volto.secondarymenu, collective.volto.socialsettings and collective.volto.subfooter are open, so their menus, social links and subfooter show again (also in design-comuni-plone-theme): `GET @dropdown-menu`, `@secondary-menu`, `@social-links` and `@subfooter`, also for visitors, without a query. Before, they got a 404 (`waf:api-endpoint`). ([#91](https://github.com/zestsoftware/plone-varnish/issues/91))
- The endpoints of collective.bookmarks are open, in Classic UI and in Volto (volto-bookmarks): `GET @bookmarks`, and `GET`, `PUT`, `POST` and `DELETE @bookmark`, with a token or login cookie. Before, they got a 404 (`waf:api-endpoint`). The query may only have `group` (and `uid` for `@bookmark`), once, and a body only `uid`, `group`, `queryparams`, `created` and `payload` (`waf:api-query`, `waf:api-body-keys`). Not `owner`: collective.bookmarks takes it from anyone, so a user could read the bookmarks of someone else, or add one to their list. ([#92](https://github.com/zestsoftware/plone-varnish/issues/92))
- `GET @bbcodesnippets_enabled` of collective.bbcodesnippets is open, with a token or login cookie, without a query, so its menu of snippets in TinyMCE (Classic UI) is filled again. Before, it got a 404 (`waf:api-endpoint`). ([#93](https://github.com/zestsoftware/plone-varnish/issues/93))
- The endpoints of collective.imageeditor are open, with a token only, so the image editor of volto-image-editor gets its settings and can remove backgrounds: `GET @image-editor-settings` and `POST @remove-background`. Before, they got a 404 (`waf:api-endpoint`). The body of `@remove-background` may only have `image`, as text (`waf:api-body-keys`), and may be as big as the body limit of the site: it is the whole image, as a data URL. ([#94](https://github.com/zestsoftware/plone-varnish/issues/94))
- The endpoints of the EEA's add-ons are open, as their Volto add-ons call them. Before, they got a 404 (`waf:api-endpoint`). For visitors too: `POST @connector-data` (eea.api.dataconnector, only `form` and `data_query` in its body), `GET @visualization` (eea.plotly), `GET @banner` (eea.banner, only `development` in its query), `GET @captchakey` and `POST @captchaverify` (eea.kitkat, only `solution` in its body), `GET @header-settings` (eea.volto.policy), `GET @genai-settings` (eea.genai.core) and `GET @eea.versions` (eea.api.versions). With a token: `POST @image-metadata`, `@image-metadata-regenerate` and `@image-alt` (eea.genai.summary), `GET @plotly_settings`, `@zotero`, `@geolocation`, `@geodata` and `@workflow.progress`, and `GET`, `POST` and `DELETE @redirects`, `POST @redirects-import` (a CSV file) and `GET @redirects-statistics` of eea.api.redirector, with only the query parameters volto-redirector sends. ([#95](https://github.com/zestsoftware/plone-varnish/issues/95))
- Each rate limit of `plone_ratelimit` is a setting in `vcl_init`: `var.global_set("plone_ratelimit_<name>", "<number>/<period>")`, for `client`, `auth`, `login`, `mail`, `form`, `users`, `comments` and `search`, read by `plone_ratelimit_setting` in `plone/client.vcl` (also for the failed HTTP Basic logins that `plone_deliver` counts).  Without one, the defaults of before apply; a value that is not `<number>/<period>` keeps the default and logs `ratelimit-setting:`. ([#99](https://github.com/zestsoftware/plone-varnish/issues/99))
- `GET @hcaptcha` is open for visitors, and the contact form (`@email-notification`) may send a `captcha` key: a contact form with hCaptcha asks Plone for the public key there and sends the token along, for Plone to check. Before, these got a 404 (`waf:api-endpoint`) and a 400 (`waf:api-body-keys`).

### Fixed

- A `:` URL encoded in the name of a query parameter of the REST API (`metadata_fields%3Alist`) is read as `:`, as Zope does, instead of refused with a 400 (`waf:api-query`): plone.restapi writes the links of its batching so, and a page that loads more results with `batching.next` got a 400 for the next page.  An encoded converter is still seen (`b_size%3Aint`). ([#75](https://github.com/zestsoftware/plone-varnish/issues/75))
- `ratelimit-login` and `ratelimit-search` also count `__ac_password` and `SearchableText` with the `:` of a converter URL encoded (`__ac_password%3Astring`, in the query string or a form): Zope decodes the name, so these passwords and searches were not counted. ([#75](https://github.com/zestsoftware/plone-varnish/issues/75))
- A page in `/etc/varnish/plone/unavailable.html` bigger than the workspace (96k), such as one with its CSS, fonts and images inline, gave an empty 503: `plone/unavailable.vcl` copied it into the workspace first. Now Varnish serves it straight from the file. ([#81](https://github.com/zestsoftware/plone-varnish/issues/81))

### Documentation

- The allow-list how-to says that methods and `allow-token` are for `api:` lines only (a path, `software:` or `query:` line with `allow:GET` allows nothing), and that a line from before for an endpoint of an add-on that is now open by default turns off its checks, also the token that an endpoint for editors needs: remove it.  A section for developers of an add-on says how to ask for support by default, and what to put in the issue. ([#98](https://github.com/zestsoftware/plone-varnish/issues/98))
- The reference of `plone/protection.vcl` lists the other software that is blocked in a table, with the name for the allow list and its paths. The image reference names 2.0.1 as the current release, the README and the set-up guide point to keeping the site up while Plone or Volto is down.
- The release notes of 2.0.0b1 say how a varnishncsa query and format for the rate limit change: `VCL_Log:ratelimit` becomes `VCL_Log:waf ~ "^ratelimit"`, and `%{VCL_Log:ratelimit}x` becomes `%{VCL_Log:waf-client}x`.
- The release notes say what sites with a varnishncsa of their own have to change: 1.2.3 the `ai-bots.format` of collective.matomoaitracker 1.1.0 (with the old one, AI agents known by their `Signature-Agent` are silently not tracked), and 2.0.0b1 the query and format of a log of the rate limit, which with `VCL_Log:ratelimit` stays empty. The Matomo AI Tracker how-to says to use the add-on release's `ai-bots.format`.


## 2.0.1 (2026-12-19)

### Added

- While Plone or Volto is down, Varnish serves the pages it has for a day, or for as long as their `stale-if-error` says (a minute for the pages that Volto renders without `Cache-Control`), and stores text compressed, so four times as many pages fit in the cache. The new include `plone/unavailable.vcl` answers the rest with a page instead of the error of Varnish, and with a JSON error for the REST API that Volto shows when a save fails. `example/volto` has a probe for Plone and one for Volto, and a backend for each. ([#40](https://github.com/zestsoftware/plone-varnish/issues/40))

### Documentation

- The links to the documentation at the bottom of the README go to the published site, https://zestsoftware.github.io/plone-varnish/.
- The reference of the image has a section on the versions: 2 is current, 1.4 a support branch (`1.4.x`) with security fixes and rebuilds while sites move to 2, and the advice to update to `:2` or `:2.0`.

### Internal

- The docs build needs Python 3.12 or newer: soupsieve 2.10, which the lock kept for older Python, had security advisories; 4.1.5 is used now.


## 2.0.0 (2026-12-18)

### Documentation

- The docs and the examples use image `:2`, and the links into the repository and the tutorial `main` again, where 2.0 is now. ([#57](https://github.com/zestsoftware/plone-varnish/issues/57))


## 2.0.0b2 (2026-12-18)

### Fixed

- A service of plone.rest called by its view name (`/++api++/@@GET_application_json_@principals`, also with `++view++`, `%40%40`, no prefix, in `:method`, or in `:action` of a form body as its value or the name of the field, also with the `.x` of an image button) is refused (`waf:api-service`, 404, in a form 400): Zope publishes it, and the API rules saw no endpoint in it, so none applied.  Only where the name starts a segment or a value, and not in `SearchableText`: a file `OUTPUT_text_2024.pdf` is no service. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))
- `plone/cache-groups.vcl`: when the new fetch of an expired page fails while Varnish still takes Plone for healthy (a 5xx, the plain text 404 of a proxy, or a timeout or no connection in Varnish), the expired page is served instead of the error (`plone_synth` or `plone_deliver` restarts once more); before, the error was served and the page dropped.  `x-plone-fresh` from a client is removed in `plone_block_junk`. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))
- `:method` and `:action` with the `.x` or `.y` of an image button (`portal_setup/manage_importAllSteps:method.x=1`), which Zope strips before it reads them, and a multipart field named on a folded line of its `Content-Disposition`, got past `body-system` and `query-system` (since 1.3): refused now. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))
- No longer refused: `GET @login` (the login providers of SSO, also for visitors), `@blocks-schema` of Volto 19 and `@sources` (for editors, `@sources` with the query parameters of `@vocabularies`), a copy or move of many items over 64 KB (`@copy`, `@move`), a password change counted as mail, and an upload of Classic UI to a view (JSON in `Accept`) read as JSON. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))
- `api-csrf` covers every API request: also a change with JSON in `Accept` to a page without `++api++`, which plone.rest takes as the content service (a Classic UI site created content from another subdomain), and an endpoint in the allow list. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))
- The limits of their own count the path as Zope reads it (`@login/`, `@login/.` and `@login//` are `@login`).  `ratelimit-login` counts every password: also a POST to the login forms of Classic UI (`login`, `login_form`, `failsafe_login`, with `@@` or `++view++`, also below `++api++`), `__ac_password` in the query string or a form of any page, and a JSON body with a login and a password on any call but POST `@login` (the JWT login of plone.restapi reads it); HTTP Basic authentication is refused once ten failed in a minute (a 401 from Plone, counted in `plone_deliver`).  `ratelimit-search` also counts a full-text search in `@querystring-search` (query string or body) and `SearchableText` with any converter.  A password change (a body with keys) is no mail for `ratelimit-mail`.  The client for the limits is `x-client-key` of `plone_detect_client_ip`: an IPv6 address counts per /64 when it writes its first four groups, also for the general limit.  No websockets: `plone_block_junk` removes `Upgrade` and `plone_recv` pipes nothing, as any request with it was piped past every limit (and a pipe carries the requests after it past every rule).  A multipart field on a folded line of its header is seen too (`__ac_password`, `:method`).  A JSON body is read for a login and password on any path, also of a DELETE, also with escapes or in UTF-16. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))
- `api-query`: a converter or record on `b_size` or `fullobjects` (`b_size:int=100000`, `fullobjects.x:record=1`), `b_size` twice, and `b_size=-1` outside `@vocabularies` and `@sources` (server errors in Plone) get a 400.  `api-batch` also limits a visitor's `b_size` in the body of `@querystring-search` (an integer up to 1000: not `1e5` or `-1`) and in the query of GET `@querystring-search`.  The query of GET `@querystring-search` may not be encoded twice (`%2561`, `%2522`): plone.restapi decodes it once more, which hid `allowedRolesAndUsers`, `SearchableText` and `b_size`.  Volto's image gallery without criteria, which asks for all children of its page, is not limited: only that request exactly. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))

### Documentation

- The links in the documentation to files in the repository, and the tutorial, use the branch `2.0.x` until 2.0 is merged into `main`: there they gave a 404 or the files of 1.x. ([#57](https://github.com/zestsoftware/plone-varnish/issues/57))
- Corrections from the review of 2.0.0b1: "while Plone is down" needs a `.probe` on the backend; pages cached longer, not a day; the subroutines called twice; the tutorial's 401 needs a logged out browser; a chunked body over the limit gets a 400; the truncated user agent; the SQL injection example; where site rules go in the examples; SSO, email logins and the catalog name in page text in the allow list how-to; `latest` and `main` are old; the docs title without the version. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))

### Internal

- The nightly rebuild rebuilds the latest final release of each major version in `MAJORS` (2 and 1), so sites on `:1` and `:1.4` keep getting Debian and Varnish security updates after 2.0.0.  The release how-to describes the final of a new major and the switch of `main`. ([#67](https://github.com/zestsoftware/plone-varnish/issues/67))


## 2.0.0b1 (2026-12-18)

### Breaking changes

- Every log line of the rules starts with `waf:` instead of `block_junk:`: a blocked request logs `waf:<rule>`, the allow list `waf:allowed`, and the `/ClassicUI` block of `plone/volto.vcl` `waf:classic-ui`. The type of attack in standard terms and the client address are on lines of their own: `waf-attack` (the attack tag of the OWASP CRS), `waf-cwe`, `waf-capec`, `waf-oat`, `waf-cve` and `waf-client`. Rules that cover several attacks (`ua-attack`, `referer-attack`, `user-agent`, `method`, `characters`, `scan`, `query-attack`, `query-system`, `body-system`, `b_start`) log the one that matched. The rate limit logs `waf:ratelimit` instead of `ratelimit:<address>`. Search the log with `varnishlog -g request -q 'VCL_Log ~ "^waf:"'`; [See what is blocked](docs/docs/how-to-guides/blocked-requests.md) has a `varnishncsa -j` format for a JSON log of blocked requests. ([#48](https://github.com/zestsoftware/plone-varnish/issues/48))
- The REST API is open only for the endpoints and methods that Volto 19 uses, recorded in a browser (`tests/record/volto_calls.md`): 404 for another endpoint (`waf:api-endpoint`), 405 for another method on it (`waf:api-method`), and without a token or login cookie 401 for everything a visitor doesn't use (`waf:api-anonymous`), such as `@system`, `@users` or changing content. A site with an add-on that has endpoints of its own (forms, TUS uploads), or another client of the API, allows them before it updates: `^api:@submit-form$ -> allow` in the allow list. Per call, the query parameters Volto sends to that endpoint, with checked values (`waf:api-query`); for visitors at most 1000 items and no `fullobjects` in `@search` (`waf:api-batch`); a JSON body (`@aliases` also a CSV file, `waf:api-content-type`) of at most 64 KB except for content, users, control panels, types and aliases (`waf:api-body-size`); and for logging in, comments, the password reset and the contact form only the keys Volto sends (`waf:api-body-keys`). Look for `waf:api-` in the log after the update. Volto's server must reach Plone directly, with `RAZZLE_INTERNAL_API_PATH` as in the Volto example: through Varnish it is a visitor without a token, and its sitemap (`@search` with a `b_size` over 1000) gets a 400 (`waf:api-batch`). ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))

### Added

- `plone/cache-groups.vcl`: expire only the pages that show what changed, with the labels that Plone puts on each page (`Cache-Groups` and `Cache-Group-Invalidation`, RFC 9875). Experimental: it needs a plone.app.caching that sends them. To use it, include `plone/cache-groups.vcl` and call `plone_groups_recv`, `plone_groups_hit`, `plone_groups_backend_response` and `plone_groups_deliver`, see [Expire only the pages a change affects](docs/docs/how-to-guides/cache-labels.md). ([#41](https://github.com/zestsoftware/plone-varnish/issues/41))
- `plone_ratelimit`: calls of the REST API that cost a client nothing and Plone or others a lot have a limit of their own per client, logged in or not: logging in 10 a minute (`waf:ratelimit-login`), the contact form and password resets 20 an hour (`waf:ratelimit-mail`), registering and adding users 20 an hour (`waf:ratelimit-users`), comments 60 an hour (`waf:ratelimit-comments`), and a full-text search without a token or login cookie 30 a minute (`waf:ratelimit-search`). ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))
- A change through the REST API with the login cookie of Classic UI (`__ac`) and no token, sent by a browser from another site or another subdomain (`Sec-Fetch-Site`), gets a 403 (`waf:api-csrf`): Plone accepts that cookie in the API without a CSRF token. ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))
- GoTestWAF found server errors in plone.restapi that the API rules now answer with a 400: a `uids` value for `@linkintegrity` that is no UID (`waf:api-query`), and a JSON body that is no object or array, or a PATCH or PUT without a body (`waf:api-body-json`). ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))
- The user agents of attack tools (sqlmap, Nikto, Nuclei, ffuf, WPScan, Nmap, OpenVAS) and of their callback hosts get a 403, found with GoTestWAF. ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))

### Documentation

- The documentation will be published to https://zestsoftware.github.io/plone-varnish/ from `main` (`.github/workflows/docs.yml`), once 2.0 is merged there; each pull request that changes `docs/` builds it, and a warning fails the build. ([#57](https://github.com/zestsoftware/plone-varnish/issues/57))
- The details moved from the README to a documentation section in `docs/`, built with Sphinx from the cookieplone documentation scaffold: tutorials, how-to guides, concepts (among them new pages on a strategy for purging and on how the URLs in Plone relate) and reference.  The README keeps the overview, a quick start and links into the docs. ([#57](https://github.com/zestsoftware/plone-varnish/issues/57))

### Internal

- `make record` makes every call a real Volto 19 sends to Plone (99, listed from Volto's source in `tests/record/volto_calls.py`), in Chromium through example/volto, as an editor and as a visitor who doesn't log in, and writes `tests/volto_traffic.vtc`: each call once for each form Volto sends it in, none of which may be blocked. `tests/record/volto_calls.md` lists those forms per call (method, path, anonymous or not, content type, JSON keys, query parameters, extra headers, largest body). The tools are in `tests/record`. ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))
- Tested in a browser on Plone 6.0.17 with Volto 17, 6.1.7 with Volto 18 and 6.2.4 with Volto 19, and each also with Classic UI. ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))
- `make drive-classic` drives Classic UI in Chromium through the rules of example/classic, as an editor, a site administrator and a visitor, and fails when a step fails or a request is blocked (`tests/record/drive_classic.js`). ([#53](https://github.com/zestsoftware/plone-varnish/issues/53))


## 1.4.4 (2026-12-18)

### Fixed

- Two ways past `body-system` and `query-system` (the ZMI and Plone's tools through `:method` or `:action`): the `.x` or `.y` of an image button after them (`portal_setup/manage_importAllSteps:method.x=1`), which Zope strips before it reads them, and a multipart field named on a folded line of its `Content-Disposition`, which Zope joins. Both are refused now, as in 2.0. ([#71](https://github.com/zestsoftware/plone-varnish/issues/71))


## 1.4.3 (2026-12-18)

### Fixed

- Three fixes of the review of 2.0 (#67): the query of GET `@querystring-search` may not be encoded twice (`block_junk:query-encoded`, 400), as plone.restapi decodes it once more and `%2561llowedRolesAndUsers_range` got past `query-catalog`; `plone_block_junk` removes `Upgrade` unless the site allows websockets (`plone_websocket`), as `plone_recv` piped any request with it past the rate limit, and only a GET is piped; a Classic UI upload to a view (`@@`, JSON in `Accept`) is no longer read as JSON. ([#69](https://github.com/zestsoftware/plone-varnish/issues/69))


## 1.4.2 (2026-12-18)

### Fixed

- A name after `++api++` gets a 404 (`block_junk:api-namespace`): plone.rest ignores it, so Plone took `/++api++x/@querystring-search` for an API request, but the rules look for `/++api++/` and skipped it, also the JSON rules against the search trick of Hotfix 20261215 (`body-catalog`). Browsers and Volto never send it; the allow list can't switch it off. ([#65](https://github.com/zestsoftware/plone-varnish/issues/65))


## 1.4.1 (2026-12-18)

### Fixed

- The image installs the Debian updates, security fixes included: the official varnish image only gets them when its Debian base image is refreshed, about once a month (`varnish:9.1` of 14 December lacked the `libzstd1` fix of 24 November, which `varnishd` loads). The nightly rebuild now also rebuilds the latest release when a Debian update is pending in it. ([#59](https://github.com/zestsoftware/plone-varnish/issues/59))
- A path in the allow list no longer switches off the block of the ZMI and Plone's tools: it skipped `system` and `encoded` too, so with `^/projects/ -> allow` a request for `/projects/manage_main` reached Plone. And `query:<path>` no longer skips `query-system` (`:method` or `:action` with a system object or an encoded letter, or a parameter name with an encoded letter). These rules now apply to allowed paths, as `query-catalog` does; the path rules are in the new `plone_block_junk_system`. `software:<name>` still skips `system` and `encoded`, for other software behind the same Varnish (`/jenkins/manage`), also when a path rule matches too: a Plone page that looks like other software, such as `/jenkins`, is allowed by its path instead (`^/jenkins(/|$) -> allow`). `encoded` also blocks an encoded slash in the path (`/news/x%2facl_users%2fmanage_main`), which Zope decodes into a separator, on every path. A request that matches both `query-system` and `query-catalog` is now logged as `query-system`. ([#63](https://github.com/zestsoftware/plone-varnish/issues/63))

### Internal

- CI builds the image of a pre-release tag such as `2.0.0b1`, under that tag only, and the nightly rebuild keeps to the latest final release: a pre-release is not rebuilt, and does not stop the rebuilds of the release before it. ([#61](https://github.com/zestsoftware/plone-varnish/issues/61))


## 1.4.0 (2026-12-16)

### Breaking changes

- Read the JSON body of an API request (`/++api++`, or JSON in `Accept`; any `Content-Type` but a form or a TUS upload, and the field `data` of a multipart form): 400 for a JSON string starting with `allowedRolesAndUsers` (`block_junk:body-catalog`), a letter, digit or `_` as a JSON escape (`block_junk:body-encoded`) and 100 or more arrays or objects opened in a row (`block_junk:body-depth`); 415 for JSON in UTF-16 or UTF-32 (`block_junk:body-charset`). A JSON body over `plone_body_limit` (10 MB) gets a 413: a Volto site where editors upload bigger files raises it. 400 for Log4j lookups, Shellshock and SQL injection in the `Referer` (`block_junk:referer-attack`). A `Range` with more than one range is removed. The README lists what Varnish and Traefik already refuse themselves (request smuggling, invalid or too many headers, `Host`), and `tests/protocol.vtc` checks the part of Varnish. The form rules don't apply to JSON, so the text of a page may mention these names; a body without `Content-Type` gets both. The Volto example sets `RAZZLE_API_PATH`, with its port. ([#47](https://github.com/zestsoftware/plone-varnish/issues/47))


## 1.3.7 (2026-12-15)

### Breaking changes

- Block a letter, digit or `_` that is URL encoded in a parameter value or in the value of an urlencoded form, and a JSON escape of a printable character (`\u0061`) in the query string: Plone decodes both, so `%61llowedRolesAndUsers_range` got past `query-catalog` and `body-catalog` of 1.3.6 (`block_junk:query-encoded`, `block_junk:body-encoded`, a 400). Browsers, Plone and Volto never encode these characters. A false positive in the query string is allowed for a path with `^query:<path>$ -> allow`. ([#49](https://github.com/zestsoftware/plone-varnish/issues/49))

### Documentation

- The examples and the README use the Plone 6.2.4 backend image, the latest security release.


## 1.3.6 (2026-12-15)

### Breaking changes

- Block the requests of Plone Security Hotfix 20261215 that the rules did not see. `allowedRolesAndUsers` in the query string gives a 400 (`block_junk:query-catalog`): `allowedRolesAndUsers_range=min` in `/@search` showed private items. A form in the request body (urlencoded, multipart, or without a `Content-Type`) is now read with `vmod_bodyaccess`: any field with `:method` (only the ZMI has those), such as `plone_utils/deleteObjectsByPaths:method=1`, and a field with `:action` and one of Plone's tools give a 400 (`block_junk:body-system`), and so does `allowedRolesAndUsers` (`block_junk:body-catalog`); a charset other than UTF-8, ASCII or Latin-1 gives a 415 (`block_junk:body-charset`). Varnish reads a form up to 10 MB and refuses a bigger one with a 413 (`block_junk:body-size`): a Classic UI site with bigger uploads sets `var.global_set("plone_body_limit", "100MB");` in its `vcl_init`, as the examples do. A build of Varnish without Docker needs `bodyaccess` and `var` from varnish-modules. ([#45](https://github.com/zestsoftware/plone-varnish/issues/45))


## 1.3.5 (2026-12-14)

### Breaking changes

- More names in the root are blocked by themselves, with all below them: `/gitlab`, `/kibana`, `/sonarqube`, `/nagios`, `/zabbix`, `/drupal`, `/joomla`, `/magento`, `/aspnet_client` (`iis`), and `/mysql` and `/dbadmin` (`phpmyadmin`) give a 404 (`block_junk:software:<name>`). A site with a page of such a name allows the software by name (`^software:gitlab$ -> allow`). Also a 404 for more VPN logins (`/dana-na`, `/vpn/index.html`, `/sslvpn/login.html`, `/global-protect/prelogin.esp`, `block_junk:software:vpn`) and for the cloud metadata address `169.254.169.254` as a segment of the path (`block_junk:scan`). ([#37](https://github.com/zestsoftware/plone-varnish/issues/37))
- WebDAV and XML-RPC are blocked. WebDAV: a 405 for all methods but those of browsers and of plone.restapi, and for PUT and DELETE outside the REST API. XML-RPC: a 415 for a POST of `text/xml`. A site that needs them allows them by name: `^software:webdav$ -> allow`, `^software:xmlrpc$ -> allow`.

### Documentation

- The README and the comments in the VCL name each rule with the common security terms (OWASP Core Rule Set, CWE, CAPEC, OWASP Automated Threats). The README has a table of all rules, and says what is not covered.

### Internal

- `make release` also works on a support branch, such as `1.3.x`.
- `make release` stops when `RELEASE_NOTES.md` has no section for the version in `version.txt`.


## 1.3.4 (2026-12-12)

### Added

- The `sentry-trace` and `baggage` headers of visitors are removed: with those, anyone could force Sentry in Volto and Plone to trace a request, whatever the sample rate. Direct requests from your own services (`plone_purge`) keep them. ([#38](https://github.com/zestsoftware/plone-varnish/issues/38))

### Internal

- A test that `/llms.txt` is not blocked, like `/robots.txt`.
- The rate limit test no longer fails now and then: it looks for a 429 among the requests over the limit, not on one exact request, which can be allowed because the limit refills all the time.


## 1.3.3 (2026-12-11)

### Breaking changes

- The names of more apps in the root are blocked by themselves, with all below them: `/solr`, `/geoserver`, `/ipfs`, `/autodiscover` and `/developmentserver` give a 404 unless the site allows the software by name (`^software:geoserver$ -> allow`). ([#33](https://github.com/zestsoftware/plone-varnish/issues/33))

### Added

- The other software that `scan-root` blocked is now in `plone_detect_software`, so a site can allow it by name and the log names it as `block_junk:software:<name>`: `apache` (`/server-status`), `atlassian` (`/rest/applinks/`), `docker` (`/v2/_catalog`), `exchange` (`/autodiscover`), `ipfs`, `kubernetes`, `laravel` (`/telescope/`), `magento`, `router` (`/webui/`), `sap` (`/developmentserver`), `solr`, `geoserver`, `spring` (`/actuator`), `vmware` (`/sdk/`, POST `/sdk`), `vpn` (`/remote/login`) and `yii` (`/debug/default/view`). ([#33](https://github.com/zestsoftware/plone-varnish/issues/33))

### Documentation

- `RELEASE_NOTES.md`: what each release means for a site, in plain terms, and what a site has to do before it updates; for every release since 1.0.0. ([#30](https://github.com/zestsoftware/plone-varnish/issues/30))

### Internal

- Changelog entries are news fragments in `news/` (`<issue>.<type>`), which towncrier puts in `CHANGES.md` at release time.  The history in `CHANGES.md` has the same sections, breaking changes first, and links to the issues. ([#30](https://github.com/zestsoftware/plone-varnish/issues/30))


## 1.3.2 (2026-12-11)

### Breaking changes

- The names of apps in the root are blocked by themselves, with all below
  them, not only with their paths below them: `/jenkins`, `/grafana`,
  `/nacos`, `/umbraco` and `/sitecore` give a 404 unless the site allows the
  software by name (`^software:jenkins$ -> allow`).  Ordinary words and names
  (`/manager`, `/exchange`, `/vpn`, `/debug`, `/hudson`) still need the path
  of the software below them.
  ([#28](https://github.com/zestsoftware/plone-varnish/issues/28),
  [#32](https://github.com/zestsoftware/plone-varnish/issues/32))

### Added

- `plone_block_junk` answers more other software with a 404, each logged as
  `block_junk:software:<name>`: Go's `/debug/pprof`, Jenkins and Hudson,
  SharePoint and FrontPage (`/_vti_bin`, `/_layouts`), Grafana, phpMyAdmin,
  Adminer, and GraphiQL and `/graphql.schema`.
  ([#24](https://github.com/zestsoftware/plone-varnish/issues/24))
- 400 for encoded control characters in the path, such as the line breaks
  `%0D%0A` of header injection, and for dots encoded twice before a plain
  slash (`%252e%252e/`) (`block_junk:characters`).
  ([#24](https://github.com/zestsoftware/plone-varnish/issues/24))
- 400 for shell commands at the start of a parameter value other than
  `SearchableText`: `|id`, `;wget`, `$(id)`, `` `id` ``, `;sleep 5`,
  `|echo ...`, also after a tab; the commands `id`, `whoami`, `uname`, `cat`,
  `wget`, `curl`, `ping`, `nslookup`, `sh`, `bash`, `sleep`, `echo`, `expr`,
  `nc`, `python` and `perl` (`block_junk:query-attack`).
  ([#24](https://github.com/zestsoftware/plone-varnish/issues/24),
  [#28](https://github.com/zestsoftware/plone-varnish/issues/28),
  [#32](https://github.com/zestsoftware/plone-varnish/issues/32))
- 400 for nested Log4j lookups (`${${lower:j}ndi:`, `${::-j}`) in the query
  string, and for template injection `${7*7}` and `#{7*7}` in parameters
  other than `SearchableText` (`block_junk:query-attack`).
  ([#32](https://github.com/zestsoftware/plone-varnish/issues/32))
- 400 for attacks in the user agent: SQL delays, `union select`, Log4j
  lookups (also nested) and Shellshock (`() { :; };`)
  (`block_junk:ua-attack`).
  ([#24](https://github.com/zestsoftware/plone-varnish/issues/24),
  [#32](https://github.com/zestsoftware/plone-varnish/issues/32))
- 403 for the Censys scanner (`block_junk:user-agent`).
  ([#24](https://github.com/zestsoftware/plone-varnish/issues/24))

### Fixed

- Pages that 1.3.1 blocked by mistake are reachable again: `/telescope…`,
  `/server-information`, `/server-status-…`, `/remote/logins`, `/sdk` (only a
  POST is VMware's API), and `xmlrpc` or `wp-…` at the start of a longer name
  (`/blog/xmlrpc-explained`).
  ([#32](https://github.com/zestsoftware/plone-varnish/issues/32))

## 1.3.1 (2026-12-09)

### Breaking changes

- `plone_block_junk` answers the ZMI (`manage`, `manage_main` and the other
  `manage_` methods) and the tools of Plone and system objects of Zope
  (`portal_*`, `acl_users`, `MailHost`, `error_log`, `virtual_hosting`,
  `Control_Panel`, ...) with a 404, also through acquisition below a page
  (`/news/portal_catalog`) (`block_junk:system`).  Use the ZMI through the
  backend itself, not through Varnish.  What Classic UI uses on them stays,
  in the root of the site only: the redirect to the login form
  (`require_login`), the control panels Actions and Configuration Registry,
  and the traceback as text in the Errors control panel
  (`/error_log/getLogEntryAsText?id=<entry>` and nothing else).
  ([#25](https://github.com/zestsoftware/plone-varnish/issues/25))
- `plone_volto_recv` answers `/ClassicUI` with a 404
  (`block_junk:classic-ui`), unless the site allows it with
  `var.global_set("plone_classic_ui", "allow");` in its `vcl_init`.  The
  Volto example has that line, set to `"block"`.
  ([#25](https://github.com/zestsoftware/plone-varnish/issues/25))

### Added

- 400 for the ZMI and system objects reached with `:method` or `:action` in
  the query string (`block_junk:query-system`).
  ([#25](https://github.com/zestsoftware/plone-varnish/issues/25))
- 400 for letters, digits and `_` URL encoded in the path or in a parameter
  name (`block_junk:encoded`), so `/%70ortal_skins` doesn't get past.
  ([#25](https://github.com/zestsoftware/plone-varnish/issues/25))

### Documentation

- README: link to the log test, which shows what plone-varnish would block in
  your own access log.

## 1.3.0 (2026-12-08)

### Breaking changes

- A parameter other than `SearchableText` that really holds the syntax of an
  attack, such as `sleep(8)` or `{{7*7}}`, is rejected with a 400.  For a
  false positive, `^query:/path$ -> allow` in the allow list skips these
  rules for a path.
  ([PR #23](https://github.com/zestsoftware/plone-varnish/pull/23))

### Added

- An allow list for false positives of `plone_block_junk`: paths in
  `/etc/varnish/allow/plone.rules` (a regular expression per line, followed
  by `-> allow`) skip the rules on the path.  Varnish rereads the file every
  10 seconds, without a reload.  Mount a directory with it over
  `/etc/varnish/allow/`.
  ([#21](https://github.com/zestsoftware/plone-varnish/issues/21))
- Each blocked request logs the rule that blocked it as
  `block_junk:<rule>`.
  ([#21](https://github.com/zestsoftware/plone-varnish/issues/21))
- `plone_block_junk` answers requests for other software (WordPress, Tomcat,
  Swagger, routers, ...) with one rule for each, logged as
  `block_junk:software:<name>`.  A site that has WordPress next to Plone
  allows it with `^software:wordpress$ -> allow` in the allow list.
  ([PR #23](https://github.com/zestsoftware/plone-varnish/pull/23))
- `plone_block_junk` rejects attacks in the query string with a 400: SQL
  injection, scripts, Log4j lookups and control characters in every
  parameter; path traversal and files of the server in every parameter but
  `SearchableText` (`block_junk:query-attack`, `block_junk:query-files`).
  ([PR #23](https://github.com/zestsoftware/plone-varnish/pull/23))
- More attacks get a 400: path traversal encoded twice (`%252e%252e%252f`)
  and SQL injection after an apostrophe in the path
  (`block_junk:characters`); in every parameter but `SearchableText`
  time-based SQL injection that the existing rule missed
  (`sleep(if(1=1,6,0))`, `||pg_sleep(1)`), template injection (`{{7*7}}`,
  `{{groovy}}`) and PHP-CGI argument injection (CVE-2024-4577)
  (`block_junk:query-attack`).
  ([PR #23](https://github.com/zestsoftware/plone-varnish/pull/23))
- The image of the latest release is rebuilt when the varnish base image is
  updated, and pushed under the same tags (`1.2.3`, `1.2`, `1`): a nightly
  workflow compares its layers with those of the base image.  Pin a digest
  to get these updates from Renovate or Dependabot.
  ([#13](https://github.com/zestsoftware/plone-varnish/issues/13))

## 1.2.3 (2026-12-04)

### Added

- `matomoaitracker.vcl` of collective.matomoaitracker 1.1.0: requests of AI
  agents that browse with a real browser are logged as `agent`, by their
  `Signature-Agent` header (Web Bot Auth) or an `Agent-NovaAct` User-Agent.
  Use the add-on, its shipper and varnishncsa images of 1.1.0.
  ([#18](https://github.com/zestsoftware/plone-varnish/issues/18))

## 1.2.2 (2026-12-03)

### Added

- 403 for a user agent cut off after `AppleWebKit/537.36`.
  ([#16](https://github.com/zestsoftware/plone-varnish/issues/16))
- 400 for requests that crash Plone: `b_start` given more than once or as a
  list, and a `sort_on` that is not an index name.
  ([#16](https://github.com/zestsoftware/plone-varnish/issues/16))
- 404 for segments starting with an encoded dot (`/%2Egit/`), `.axd`,
  `.tfstate.backup`, Postman collections, and in the root the runtime
  configuration of JavaScript apps, credential files and the APIs of
  container registries, Kubernetes, Magento, Yii debug and IPFS.
  ([#16](https://github.com/zestsoftware/plone-varnish/issues/16))

## 1.2.1 (2026-12-03)

### Added

- `csp-reporting.vcl` of plone-csp-reporting 1.0.0, for sites that collect
  the Content-Security-Policy reports of browsers: it passes them on and lets
  each client send at most 20 a minute.  `make update-csp-reporting
  VERSION=<release>` takes it from a release, CI checks it.
  ([#14](https://github.com/zestsoftware/plone-varnish/issues/14))

### Documentation

- Badges at the top of the README, like in collective.matomoaitracker.
- README: the Matomo AI Tracker setup under its own heading, "Supported
  extensions".

## 1.2.0 (2026-12-03)

### Added

- `matomoaitracker.vcl` of collective.matomoaitracker 1.0.0a2, for sites
  that track AI bots in Matomo: `include "matomoaitracker.vcl";`, without a
  copy in each site.  The release is in the image label
  `io.github.collective.matomoaitracker.version`.
  ([#11](https://github.com/zestsoftware/plone-varnish/issues/11))

## 1.1.4 (2026-12-03)

Released from the `1.1.x` branch, for sites that stay on 1.1.

### Added

- The changes of 1.2.2: 403 for a user agent cut off after
  `AppleWebKit/537.36`; 400 for `b_start` given more than once or as a list,
  and a `sort_on` that is not an index name; 404 for more scans.
  ([#16](https://github.com/zestsoftware/plone-varnish/issues/16))

## 1.1.3 (2026-11-30)

### Fixed

- Sitemaps are cached for an hour for anonymous visitors: `sitemap.xml.gz`
  (Classic, also with `?page=N`, and Volto), Volto's `sitemapN.xml.gz` and
  `sitemap-index.xml`, at the root and in language folders.  Plone and Volto
  send them without `Cache-Control`, so each request was a full catalog dump
  in Plone.  A PURGE of a page doesn't reach them.
  ([#9](https://github.com/zestsoftware/plone-varnish/issues/9))

## 1.1.2 (2026-11-29)

### Fixed

- A plain text 404 is not cached: that is the 404 of a proxy without a route
  for the site yet, like Traefik during a deploy or a restart until the site
  is healthy.  Cached for 5 minutes, it kept the site "not found" after it
  was up.  Plone's and Volto's 404s are never plain text; Plone's are still
  cached.
  ([#7](https://github.com/zestsoftware/plone-varnish/issues/7))

### Internal

- CI names the run of a release tag "Release <version>".
  ([#5](https://github.com/zestsoftware/plone-varnish/issues/5))

## 1.1.1 (2026-11-29)

### Fixed

- Multilingual Volto sites: pages and `/++api++` requests in a language
  folder can be cached.  For anonymous visitors `plone_volto_recv` removes
  the `I18N_LANGUAGE` cookie where the first path segment is a language, and
  `plone_volto_backend_response` removes Volto's `Set-Cookie: I18N_LANGUAGE`
  from such pages; the URL decides their language.  Other cookies are kept.
  ([#3](https://github.com/zestsoftware/plone-varnish/issues/3))

## 1.1.0 (2026-11-26)

### Breaking changes

- Neutral names, so that any Plone project (and cookieplone) can use it: the
  subroutines are `plone_*` instead of `zest_*`, the ACLs `plone_proxies` and
  `plone_purge`, and the includes are in `/etc/varnish/plone/` instead of
  `/etc/varnish/zest/`.  Rename them in your `default.vcl`.
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))
- Images only for releases: no more `main` and `latest` tags.
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))

### Added

- MIT License instead of GPL-2.0, like cookieplone (`LICENSE.md`).
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))
- New `plone/caching.vcl`: the caching every Plone site needs, Classic UI and
  Volto, from the VCL of the cookieplone template and of plone.recipe.varnish.
  PURGE bans by URL whatever Host the purger sends; other methods are passed,
  not piped, so they count for the rate limit; anonymous requests with a
  cookie that changes the page are passed.
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))
- New `plone/volto.vcl`: pages that Volto renders, and `/static/`.
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))
- Examples for Volto (`example/volto/`) and Classic UI (`example/classic/`).
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))
- `CONTRIBUTORS.md` and `version.txt`, which CI checks against the release
  tag.
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))

### Fixed

- `plone_block_junk` leaves PURGE and BAN to `plone_purge_allowed`: a BAN has
  a regular expression as its URL.
  ([#1](https://github.com/zestsoftware/plone-varnish/issues/1))

## 1.0.0 (2026-11-26)

### Added

- First version: `zest/client.vcl` (client address from X-Forwarded-For,
  forwarding it, PURGE and BAN only directly) and `zest/protection.vcl`
  (blocking scanners and junk, rate limit), on Varnish 9.1.0.
