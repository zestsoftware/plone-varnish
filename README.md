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
  `node_modules`, `/etc/passwd`, private keys, the login pages of other
  software: answered by Varnish, never by Plone.  Of 2,257 scanner requests
  in one day on a production site, Varnish answered 1,753 itself.
- ✅ **Prevents access to management views and internal components** (admin
  interface restriction, attack surface reduction).  The ZMI (`manage_main`)
  and Plone's tools and system objects (`portal_setup`, `acl_users`,
  `MailHost`), where security hotfixes keep closing holes, get a 404, also
  below a page and with `:method` in the query string.  Use the ZMI through the
  backend itself.  Volto's `/ClassicUI` is blocked too, unless one line allows
  it.
- ✅ **Blocks WebDAV and XML-RPC** (method enforcement, attack surface
  reduction).  Old ways to change content and call methods from outside, which
  hardly any site uses.  The REST API keeps working, and one line allows them.
- ✅ **Opens the REST API only for what Volto uses** (positive security
  model, attack surface reduction).  The endpoints and methods that a real
  Volto 19 sends, recorded in a browser; visitors without a token only
  reach what a visitor uses.  `@system`, `@users` or an unknown endpoint is
  answered by Varnish, and one line opens an add-on's endpoint.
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

For security officers: [Security terms](#security-terms) maps every rule to
OWASP CRS, CWE and OWASP Automated Threats, and says what is not covered.

**Caching**

- ✅ **Caches Plone right.**  It follows plone.app.caching, never caches logged
  in users, drops tracking cookies, and caches Volto's pages and build.
- ✅ **Purges reliably.**  Plone's purge requests hit, whatever host name they
  are sent with.
- ✅ **Bridges a restart.**  What is in the cache is still served while Plone
  restarts or is slow, also when it has just expired.  Your
  [Plone settings](#plone-settings) decide which pages are cached.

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

## Use it

Traefik hands every request to Varnish.  What Varnish does not answer itself
goes back to Traefik on an internal entrypoint, which adds the
VirtualHostMonster path and routes it to Volto or Plone:

```
client → Traefik (public) → Varnish → Traefik (internal, rewrite) → Volto / Plone
```

### 1. `docker-compose.yml`

A Volto site.  The routers to Volto and Plone are on the internal entrypoint
only, so nobody can skip Varnish:

```yaml
services:
  traefik:
    image: traefik:v3.8
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --entrypoints.web.address=:80
      - --entrypoints.internal.address=:8000
      - --entrypoints.internal.forwardedHeaders.trustedIPs=172.31.231.11
    ports:
      - "80:80"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks:
      default:
        ipv4_address: 172.31.231.10

  varnish:
    image: ghcr.io/zestsoftware/plone-varnish:1
    volumes:
      - ./default.vcl:/etc/varnish/default.vcl:ro
    networks:
      default:
        ipv4_address: 172.31.231.11
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-varnish.loadbalancer.server.port=80
      - traefik.http.routers.rt-public.rule=Host(`plone.localhost`)
      - traefik.http.routers.rt-public.entrypoints=web
      - traefik.http.routers.rt-public.service=svc-varnish

  frontend:
    image: plone/plone-frontend:19.8.3
    environment:
      RAZZLE_API_PATH: http://plone.localhost
      RAZZLE_INTERNAL_API_PATH: http://backend:8080/Plone
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-frontend.loadbalancer.server.port=3000
      - traefik.http.routers.rt-frontend.rule=Host(`plone.localhost`)
      - traefik.http.routers.rt-frontend.entrypoints=internal
      - traefik.http.routers.rt-frontend.service=svc-frontend

  backend:
    image: plone/plone-backend:6.2.4
    environment:
      SITE: Plone
    volumes:
      - data:/data
    labels:
      - traefik.enable=true
      - traefik.http.services.svc-backend.loadbalancer.server.port=8080
      - traefik.http.routers.rt-api.rule=Host(`plone.localhost`) && PathPrefix(`/++api++`)
      - traefik.http.routers.rt-api.entrypoints=internal
      - traefik.http.routers.rt-api.service=svc-backend
      - traefik.http.routers.rt-api.middlewares=mw-vhm-api
      - "traefik.http.middlewares.mw-vhm-api.replacepathregex.regex=^/\\+\\+api\\+\\+($$|/.*)"
      - "traefik.http.middlewares.mw-vhm-api.replacepathregex.replacement=/VirtualHostBase/http/plone.localhost:80/Plone/++api++/VirtualHostRoot$$1"

networks:
  default:
    ipam:
      config:
        - subnet: 172.31.231.0/24

volumes:
  data: {}
```

### 2. `default.vcl`

Next to it.  Only what is specific to your site: the backend, your proxies
and who may purge.  Everything else comes from the includes.

```vcl
vcl 4.1;

include "plone/client.vcl";
include "plone/protection.vcl";
include "plone/caching.vcl";
include "plone/volto.vcl";               # Volto only

backend traefik {
    .host = "traefik";
    .port = "8000";                      # Traefik's internal entrypoint
}

# The proxies between the client and Varnish, and nothing else.
acl plone_proxies {
    "172.31.231.10";                     # Traefik
}

# Once per proxy hop: here only Traefik.
sub plone_strip_proxies {
    call plone_strip_proxy;
}

# Who may PURGE and BAN, directly: the containers of the stack.
acl plone_purge {
    "localhost";
    "172.31.231.0"/24;
}

# Access to /ClassicUI: "block" (a 404) or "allow".  Volto only.
# The biggest form or JSON body (upload) in a request; a bigger one gets a 413.
sub vcl_init {
    var.global_set("plone_classic_ui", "block");   # Volto only
    var.global_set("plone_body_limit", "10MB");
}

sub vcl_recv {
    set req.backend_hint = traefik;
    call plone_detect_client_ip;
    call plone_block_junk;
    # Your own redirects and blocks go here.
    call plone_volto_recv;               # Volto only
    call plone_recv;                     # last: it returns
}

sub vcl_miss { call plone_ratelimit; }
sub vcl_pass { call plone_ratelimit; }
sub vcl_pipe { call plone_forward_client_ip; }
sub vcl_backend_fetch { call plone_forward_client_ip; }

sub vcl_backend_response {
    call plone_volto_backend_response;   # Volto only
    call plone_backend_response;
}

sub vcl_deliver { call plone_deliver; }
sub vcl_synth { call plone_synth; }
```

### 3. Plone

Install plone.app.caching, import "With caching proxy", and enable purging to
`http://varnish:80`.  Varnish caches only what Plone allows, so these
settings decide how much it can do: see [Plone settings](#plone-settings).

### Classic UI

Leave out the frontend, `volto.vcl` and its two calls, and route all paths on
the internal entrypoint to Plone with one rewrite: `^/(.*)` →
`/VirtualHostBase/http/plone.localhost:80/Plone/VirtualHostRoot/$1`.

### Try it

Both setups are in [example/](example/), with every line explained:

```
cd example/volto          # or example/classic
docker compose up -d --build
open http://plone.localhost:8090      # 8091 for classic; admin / admin
docker compose down -v
```

## How it works

### How requests go

```
client → (load balancer) → Traefik, public entrypoint → Varnish
       → Traefik, internal entrypoint: VirtualHostMonster rewrite → Volto / Plone
```

- **Varnish sees the public URL.**  The VirtualHostMonster rewrite happens
  behind Varnish, when Traefik routes the request a second time.  So the rules
  work on public paths, the same for every site, and a PURGE of a path matches
  what is in the cache.
- **Varnish goes back to Traefik on an internal entrypoint** that is not
  published.  Not on the public entrypoint with a router that matches a
  header such as `X-Varnish-Routed`: anybody can send that header and skip
  Varnish.
- **The client comes from `X-Forwarded-For`.**  Every proxy in front of
  Varnish appends to it.  The first proxy you control trusts nothing from the
  internet; each next one trusts the one before it (Traefik:
  `forwardedHeaders.trustedIPs`).  Varnish passes only the client on, and
  Traefik's internal entrypoint trusts Varnish, so Plone and Volto see the
  client.

### The includes

`plone/client.vcl`

- `plone_detect_client_ip`: sets `req.http.x-client-ip` from
  `X-Forwarded-For`, skipping your own proxies from the right (a fixed number
  of hops, and only addresses in `plone_proxies`).  Addresses the client put in
  front itself are ignored.  It also removes the `sentry-trace` and `baggage`
  headers of visitors: with those, anyone can force Sentry in Volto and Plone
  to trace a request, whatever the sample rate, and use up the quota.  Direct
  requests from `plone_purge`, your own services, keep them.  A
  trace that Sentry starts in the browser is therefore not continued on the
  server.
- `plone_forward_client_ip`: sends only that client to the backend in
  `X-Forwarded-For`, so Traefik, Volto and Plone can't be given a forged one.
- `plone_purge_allowed`: PURGE and BAN only directly from `plone_purge`, never
  through a proxy.

`plone/protection.vcl`

- `plone_block_junk`: answers scanners and junk without the backend.  It looks
  at the path, and in the query string at `b_start` and `sort_on`, which Plone
  itself parses, and at the syntax of attacks.
  - 400: invalid UTF-8 (a server error in Zope), path traversal (also
    encoded twice, `%252e%252e%252f` or `%252e%252e/`), SQL injection after
    an apostrophe in the path (`'%20union%20select`, `'OR(SLEEP(8))`),
    characters that are never in a Plone path (quotes, `<>`, backslash, `{}`,
    `|`, `==`, `&&`: JavaScript and escaped JSON cut out of bundles and Volto
    pages; encoded control characters such as the line breaks `%0D%0A` of
    header injection), SQL delays, `union select`, Log4j lookups (also
    nested: `${${lower:j}ndi:`) and Shellshock (`() { :; };`) in the user
    agent, a
    `b_start:int` that is not an integer, `b_start` given more than once or as
    a list (`b_start:int:list`), and a `sort_on` with anything but letters,
    digits and `_` (SQL injection).
  - 400 in the query string: the syntax of an attack (SQL injection, scripts,
    Log4j lookups, also nested, control characters), also in
    `SearchableText`; path
    traversal, `/etc/passwd`, `win.ini`, `file://`, any delay such as
    `sleep(if(...))` or `||pg_sleep(1)`, template injection (`{{7*7}}`,
    `${7*7}`, `#{7*7}`, `{{groovy}}`), PHP-CGI arguments (CVE-2024-4577: a soft hyphen
    `%AD` starting a parameter name, `allow_url_include`,
    `auto_prepend_file`) and shell commands (`|id`, `;wget`, `$(id)`,
    `` `id` ``, `;sleep 5`, `|echo ...`) in every other parameter.  Visitors can search for words that
    attacks use too, such as `union select`, `<script>` or
    `../../etc/passwd`.
  - 404 anywhere: segments starting with a dot, also encoded as `%2e` (except
    `/.well-known/`),
    extensions that are never Plone content (`.php`, `.yml`, `.env`, `.log`,
    `.tfstate`, `.pem`, `.axd`, backups, ...), `node_modules`, `phpinfo`,
    secrets such as `id_rsa`, Postman collections, the cloud metadata address
    `169.254.169.254` (SSRF probes), and "links" that crawlers cut out of CSS, SVG
    and fonts (SVG path data, glyph names, comma lists).
  - 404 only in the root: archives, `package.json` and other build files,
    `Makefile` and friends, `*.config.js`, the runtime configuration of
    JavaScript apps (`env.js`, `config.js`, `aws-exports.js`), credential
    files (`auth.json`, `client_secrets.json`, `env.txt`), and paths of
    software that is not known (`/evox/`, `/odinhttpcall…`).  Deeper in the
    site such files may be uploads by editors.
  - 404 for other software that scanners look for, each with its own name:
    `wordpress`, `tomcat` (and JBoss), `nacos`, `druid`, `swagger`, `graphql`
    (and GraphiQL), `struts` (`/index.do`, `/login.action`), `router`,
    `exchange`, `vpn`, `umbraco`, `sitecore`, `docker`, `elasticsearch`,
    `pprof` (Go's `/debug/pprof`), `jenkins` (and Hudson), `sharepoint` (and
    FrontPage), `grafana`, `phpmyadmin`, `adminer`, `atlassian`
    (`/rest/applinks/`), `apache` (`/server-status`), `laravel` (Telescope),
    `vmware` (`/sdk/`), `spring` (`/actuator`), `solr`, `geoserver`, `sap`
    (`/developmentserver`), `kubernetes`, `magento`, `yii` (debug), `ipfs`,
    `gitlab`, `kibana`, `sonarqube`, `nagios`, `zabbix`, `iis`
    (`/aspnet_client`), `drupal`, `joomla`; container registries count as
    `docker`, `/autodiscover` as `exchange`, `/webui/` as `router`, `/mysql`
    and `/dbadmin` as `phpmyadmin`, and `/remote/login`, Pulse Secure
    (`/dana-na`) and Citrix (`/vpn/index.html`) as `vpn`.  The name of an app in
    the root (`/jenkins`, `/grafana`, `/solr`) is blocked by itself, with
    all below it; a site with a page of that name allows the software by name
    (see below).  Ordinary words and names (`/manager`, `/exchange`, `/vpn`,
    `/debug`, `/hudson`, `/telescope`, `/sdk`) are blocked only with the
    paths of that software below them.
  - 405 for CONNECT, TRACE and TRACK, and for WebDAV: every method but GET,
    HEAD, POST, OPTIONS, PUT, PATCH and DELETE, and PUT and DELETE outside the
    REST API (`/++api++`, or a request with `Accept: application/json`).
  - 415 for XML-RPC: a POST with `Content-Type: text/xml`.
  - 400 for `allowedRolesAndUsers` in the query string (except in
    `SearchableText`): the security filter of the catalog, which
    `allowedRolesAndUsers_range=min` turns off in `/@search` (Plone Security
    Hotfix 20261215).  Plone and Volto never send it.
  - A form in the body (a POST, PUT or PATCH that is urlencoded,
    `multipart/form-data`, or has no `Content-Type`) is read too, because
    Zope reads its fields like those of the query string:
    `plone_utils/deleteObjectsByPaths:method=1` in a body calls the tool just
    the same.  400 for any field with `:method` (only the ZMI has those,
    and it is used on the backend itself), for a field with `:action`
    together with one of Plone's tools or an encoded letter (Plone's
    portlet and content rule forms use `:action` with a view; in multipart:
    any part named with `:method` or `:action`), and for
    `allowedRolesAndUsers`; 415 for a
    charset other than UTF-8, ASCII or Latin-1, which would hide the names of
    the fields.
  - The JSON of an API request is read too: plone.restapi reads any body of
    an API request that is not a form as JSON, whatever its `Content-Type`,
    and the field `data` of a multipart form.  400 for a JSON string that
    starts with `allowedRolesAndUsers` (in a query posted to
    `@querystring-search`), for a letter, digit or `_` as a JSON escape
    (`\u0061`), which would hide it, and for 100 or more arrays or objects
    opened in a row, which give a server error in Plone; 415 for JSON in
    UTF-16 or UTF-32.  The rules for forms don't apply to JSON, and these
    look at the JSON only, not at the text in it: a page about the catalog
    or about JSON escapes can be saved.  A body without `Content-Type` gets
    both, as Zope reads it as a form.  Not a TUS upload
    (`application/offset+octet-stream`), which is a file.
  - The REST API (`/++api++`, or a request with `Accept: application/json`)
    is open only for what Volto uses: the endpoints and methods recorded
    from Volto 19 (`tests/record/volto_calls.md`).  404 for an endpoint that
    Volto doesn't use (`@principals`, `@tus-upload`, `@unknown`), 405 for a
    method it doesn't use on that endpoint (`DELETE @search`, `PUT` on a
    page).  Without a token or login cookie, 401 for everything but what a
    visitor uses: reading pages, navigation, search, listings, vocabularies
    and comments, `@site` and the registration form; and posting a comment,
    the contact form, registering, a password reset and logging in.  Plone's
    permissions still decide: the token is only checked to be there.  Views
    (`@@images`) are no endpoints, and Classic UI asking JSON of its pages and
    views is left alone.  An add-on with endpoints of its own, or another
    client of the API, needs them in the allow list (see below).
  - Per call of the REST API: the query parameters that Volto sends to that
    endpoint (`@search` takes any index, as Volto's search page passes on its
    own query string; `@search`, `@vocabularies`, `@sharing` and `@groups`
    take any name, as Volto puts the typed text in the URL without encoding
    it, so `tom & jerry` turns `jerry` into a name; an encoded letter, digit
    or `_.:-` in a name is blocked everywhere), and none on a POST, PUT, PATCH or DELETE; integers for
    `b_size`, `b_start`, `limit` and depths, `ascending`, `descending` or
    `reverse` for `sort_order`, a flag for `fullobjects` and the like, names
    for `metadata_fields` and `expand`, UIDs for `uids`: 400.  A visitor gets at most 1000
    items at a time and no `fullobjects` in `@search` (400).  A body must be
    JSON (`@aliases` also takes its CSV file): 415.  At most 64 KB, except
    where editors upload (content, users, control panels, types, aliases),
    and from a visitor always: 413.  What a visitor sends to log in, comment,
    reset a password and the contact form may only have the keys Volto
    sends, with text, numbers, `true`, `false` or `null` as values: 400.
    JSON for the API is an object or an array, and a PATCH or PUT has a
    body (except PATCH `@workingcopy`), as plone.restapi gives a server
    error on anything else: 400.
  - 403 for a change through the REST API with the login cookie of Classic
    UI (`__ac`) and no token, that a browser sends from another site or
    another subdomain (`Sec-Fetch-Site`): Plone accepts that cookie in the
    API without a CSRF token.  The cookie is `SameSite=Lax` and a JSON body
    needs CORS, but for the cookie another subdomain is the same site.
  - Varnish keeps the body in memory while it reads it, up to 10 MB; a
    bigger form or JSON body gets a 413.  Volto sends files as JSON, in
    base64: a third bigger than the file.  A site where editors upload
    bigger files raises the limit in its `vcl_init`:

    ```vcl
    sub vcl_init {
        var.global_set("plone_body_limit", "100MB");
    }
    ```
  - 400 for Log4j lookups, Shellshock and SQL injection in the `Referer`,
    as in the user agent.  SQL injection only with whitespace, or `sleep(`
    after an apostrophe: a visitor who searched for `sleep(5)` in Volto has
    that in the `Referer` of the next page.
  - A `Range` with more than one range is removed: Varnish serves one range
    from the cache, but on a pass Zope answers every range, also
    overlapping ones (`bytes=0-,0-,0-` sends the file three times).
    Browsers and video players ask for one.
  - 403 for truncated scraper user agents
    (cut off after the platform, or after `AppleWebKit/537.36`), the
    Censys scanner, and the user agents of attack tools and their callback
    hosts (sqlmap, Nikto, Nuclei, ffuf, WPScan, Nmap, OpenVAS, Burp
    Collaborator and the like, as in CRS rule 913100).

  Not blocked, because a Plone site may have such content: names like
  `test`, `api`, `status`, `health`, `info`, `version`, `mcp`.  The rate limit
  takes care of scanners that try those.

  Each blocked request logs the rule that blocked it, the type of attack in
  standard terms and the client address, see
  [Security terms](#security-terms) for all rules:

  ```
  varnishlog -g request -q 'VCL_Log ~ "^waf:"'
  ```

  A log of blocked requests as JSON, one line each, with `varnishncsa -j`:

  ```
  varnishncsa -j -q 'VCL_Log ~ "^waf:"' -F '{"time":"%{%Y-%m-%dT%H:%M:%S%z}t","method":"%m","url":"%U%q","status":%s,"waf":{"rule":"%{VCL_Log:waf}x","attack":"%{VCL_Log:waf-attack}x","cwe":"%{VCL_Log:waf-cwe}x","capec":"%{VCL_Log:waf-capec}x","oat":"%{VCL_Log:waf-oat}x","cve":"%{VCL_Log:waf-cve}x","client":"%{VCL_Log:waf-client}x"}}'
  ```

  ```json
  {"time":"2026-12-15T20:36:54+0000","method":"GET","url":"/?q=%3Cscript%3Ealert(1)","status":400,"waf":{"rule":"query-attack","attack":"attack-xss","cwe":"CWE-79","capec":"CAPEC-63","oat":"","cve":"","client":"192.0.2.10"}}
  ```

  For a false positive, such as an uploaded `backup.zip` in the root, put the
  path in the allow list `/etc/varnish/allow/plone.rules`.  Varnish rereads
  it every 10 seconds, without a reload or restart.  A path that matches
  skips the rules on the path (`characters`, `not-a-url`, `scan`,
  `scan-root`, `software`); the other rules still apply.  One regular expression per line, matched
  against the path without the query string, followed by `-> allow`:

  ```
  (?i)^/backup\.zip$ -> allow
  ^/projects/2026,q1,q2,q3$ -> allow
  ```

  A site that has one of the other software next to Plone, behind this
  Varnish, allows it by name.  All its paths then skip the rules on the path,
  so `/wordpress/index.php` works too, and a page `/jenkins` in a Plone site
  needs `^software:jenkins$ -> allow`:

  ```
  ^software:wordpress$ -> allow
  ```

  WebDAV and XML-RPC have a name too, for a site that needs them:

  ```
  ^software:webdav$ -> allow
  ^software:xmlrpc$ -> allow
  ```

  For a false positive of `query-attack`, `query-files` or `query-encoded`,
  put `query:` before the path.  This skips the rules on the query string,
  except `query-catalog`:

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
- `plone_ratelimit`: 100 backend requests per 10 seconds per client, 300 with a
  login cookie or `Authorization`.  Cache hits don't count.  Rejected requests
  get a 429 and are logged as `waf:ratelimit`.  Calls of the REST API that
  cost a client nothing and Plone or others a lot have a limit of their own,
  for every client (Plone treats a forged token as a visitor, so a cookie
  can't buy more), logged as `waf:ratelimit-<name>`:
  - `login`: logging in, 10 a minute;
  - `mail`: the contact form and password resets, 20 an hour;
  - `users`: registering and adding users, 20 an hour;
  - `comments`: posting comments, 60 an hour;
  - `search`: a full-text search without a token or login cookie, 30 a
    minute (editors search as they type in Volto's object browser).

  ```
  varnishlog -g request -q 'VCL_Log ~ "^waf:" and RespStatus == 429'
  ```

`plone/caching.vcl`

- `plone_recv`:
  - PURGE bans every cached object with that URL, whatever `Host` the purger
    sends (Plone sends the host of Varnish, not the public one).  BAN takes a
    regular expression on the URL, for the host it is sent to.
  - Only GET and HEAD come from the cache.  Other methods are passed (not
    piped, so they count for the rate limit); websockets are piped.
  - Logged in users (`__ac`, `auth_token`, `_ZopeId`, `Authorization`) are
    passed, except for static resources (`++plone++`, `++resource++`,
    `++theme++`, `++webresource++`), which are the same for everybody.
  - Cookies other than Plone's and a load balancer's are removed.  A request
    that still has `statusmessages`, `I18N_LANGUAGE` or the clipboard is
    passed: the page depends on it.  On Volto sites `plone_volto_recv`
    removes `I18N_LANGUAGE` first where the URL has a language.
  - JSON for a URL that also has an HTML page (plone.restapi with Classic UI)
    is passed.  Large media and archives are streamed, not stored.
- `plone_backend_response`: caches what the backend allows with
  `Cache-Control` (plone.app.caching), never responses with `Set-Cookie`,
  `private`, `no-cache` or `no-store`, nor responses without any caching
  headers (no plone.app.caching rule: they may be personal).  404 for 5
  minutes, except a plain text 404: that comes from a proxy without a route
  yet (Traefik during a deploy), not from Plone.  Icons for a day.  Sitemaps
  (`sitemap.xml.gz`, `sitemapN.xml.gz`, `sitemap-index.xml`, also in a
  language folder) for an hour, for anonymous visitors; they have no
  `Cache-Control` and a PURGE doesn't reach them.  Errors are not cached; a failed background
  refresh keeps serving the stale page.  Stale pages are served for at most a
  minute while Plone is healthy, ten minutes while it is down.
- `plone_deliver`: `X-Cache` (HIT or MISS) and `X-Cacheable` (why), and
  `s-maxage=0` for caches after this one, so a purge reaches everything.
- `plone_synth`: a plain error page, and redirects:
  `return (synth(301, "/new/path"))` in `vcl_recv`.

`plone/volto.vcl`, for Volto sites on top of `caching.vcl`:

- `plone_volto_recv`: Volto's build under `/static/` comes from the cache for
  logged in users too.  On a multilingual site, an anonymous request for a
  path whose first segment is a language (`/nl/...`, `/++api++/nl/...`) loses
  its `I18N_LANGUAGE` cookie: the URL decides the language there, in Volto and
  in Plone, so the request is not passed for it.
- `plone_volto_backend_response`: pages that Volto renders have no
  `Cache-Control`; for anonymous visitors they are cached for 30 seconds,
  and banned by a PURGE of their URL like the content they show.  Volto's
  `Set-Cookie: I18N_LANGUAGE` on a page in a language folder is removed for
  anonymous visitors, so the page can be cached; Volto sets the cookie again
  in the browser.  Other cookies are kept, and then the page is not cached.
  Volto itself should stop setting the cookie on the response:
  [plone/volto#8561](https://github.com/plone/volto/issues/8561).

A language is two letters, optionally with a region (`pt-br`), as in
plone.app.multilingual.  On a site that is not multilingual, a top level
folder with a two letter name is treated the same: harmless, because without
plone.app.multilingual the cookie only sets the interface language.

`plone/cache-groups.vcl`, on top of `caching.vcl`, for a Plone that sends
cache labels (experimental: [plone.app.caching](https://github.com/plone/plone.app.caching),
branch `magic-wand`):

- Plone gives each page labels for what it shows, in the `Cache-Groups` header
  of [RFC 9875](https://www.rfc-editor.org/rfc/rfc9875.html).  A change expires
  only the pages with the labels it affects, so pages can be cached for a day.
- `plone_groups_recv`: a PURGE of `/@@purge-labels/<label>,<label>`, only from
  `plone_purge`.
- `plone_groups_backend_response`: the `Cache-Group-Invalidation` header on the
  response to a POST, PUT, PATCH or DELETE.  The pages have expired before the
  editor sees the result.
- `plone_groups_hit`: while Plone is healthy, nobody gets an expired page.  While
  it is down, an expired page is better than none.
- `plone_groups_deliver`: the labels don't leave Varnish.

```vcl
include "plone/cache-groups.vcl";       # after caching.vcl

sub vcl_recv {
    ...
    call plone_block_junk;
    call plone_groups_recv;
    call plone_recv;
}
sub vcl_hit { call plone_groups_hit; }
sub vcl_backend_response {
    call plone_groups_backend_response;
    call plone_backend_response;
}
sub vcl_deliver {
    call plone_deliver;
    call plone_groups_deliver;
}
```

With Volto, call `plone_volto_recv` after `plone_groups_recv`, and
`plone_volto_backend_response` after `plone_groups_backend_response`.  The
pages need labels too: a Volto that takes them over from the REST API
(experimental, branch `cache-labels`), and that asks Plone directly
(`RAZZLE_INTERNAL_API_PATH`), because the labels don't leave Varnish.  Set
`querystringSearchGet` to `true`: a listing that Volto requests with a POST has
no labels.

## Security terms

plone-varnish is a set of application-specific WAF rules (virtual patching)
and rate limiting, at the reverse proxy.  This table maps each rule to the
terms of the [OWASP Core Rule Set](https://coreruleset.org/) (CRS),
[CWE](https://cwe.mitre.org/), [CAPEC](https://capec.mitre.org/) and
[OWASP Automated Threats](https://owasp.org/www-project-automated-threats-to-web-applications/)
(OAT).  The comments in the VCL use the same terms.  They classify the rules:
plone-varnish does not contain the rules of the CRS.

Each blocked request logs these terms, one `VCL_Log` line each:

```
waf:query-attack          the rule of plone-varnish, as in the allow list
waf-attack:attack-sqli    the attack tag of the CRS for that kind of rule
waf-cwe:CWE-89            the weakness
waf-capec:CAPEC-66        the attack pattern
waf-oat:OAT-014           the automated threat
waf-cve:CVE-2021-44228    the vulnerability, for rules against one exploit
waf-client:192.0.2.10     the client address
```

A term that doesn't apply is not logged.  A rule that covers more than one
attack logs the one that matched: one row each in the table.  For a log of
blocked requests as JSON, see `plone_block_junk` above.

| `waf` | Protection | `waf-attack` | `waf-cwe` | `waf-capec`, `waf-oat`, `waf-cve` |
|---|---|---|---|---|
| `user-agent` | Bot mitigation: a truncated user agent of a scraper | `attack-reputation-scanner` | | OAT-011 Scraping |
| `user-agent` | Scanner detection: truncated user agent of a scanner, Censys, attack tools (sqlmap, Nikto, Nuclei, ...) | `attack-reputation-scanner` | | CAPEC-310, OAT-014 Vulnerability Scanning |
| `ua-attack` | SQL injection (SQLi) in the `User-Agent` | `attack-sqli` | CWE-89 | CAPEC-66 |
| `ua-attack` | Log4Shell (RCE) in the `User-Agent` | `attack-rce` | CWE-917 | CVE-2021-44228 |
| `ua-attack` | Shellshock (RCE) in the `User-Agent` | `attack-rce` | CWE-78 | CVE-2014-6271 |
| `referer-attack` | SQL injection (SQLi) in the `Referer` | `attack-sqli` | CWE-89 | CAPEC-66 |
| `referer-attack` | Log4Shell (RCE) in the `Referer` | `attack-rce` | CWE-917 | CVE-2021-44228 |
| `referer-attack` | Shellshock (RCE) in the `Referer` | `attack-rce` | CWE-78 | CVE-2014-6271 |
| `method` | Method enforcement: CONNECT, open proxy probes | `attack-generic` | CWE-441 | |
| `method` | Method enforcement: TRACE and TRACK, Cross-Site Tracing (XST) | `attack-generic` | | CAPEC-107 |
| `webdav` | Method enforcement (allowlist of methods): WebDAV | `attack-generic` | CWE-749 | |
| `xmlrpc` | Attack surface reduction: XML-RPC | `attack-protocol` | CWE-749 | OAT-007 Credential Cracking |
| `utf-8` | Protocol enforcement: UTF-8 encoding abuse | `attack-protocol` | CWE-176 | |
| `encoded` | Protocol enforcement: URL encoding abuse | `attack-protocol` | CWE-177 | |
| `characters` | Path traversal in the path, also double encoded | `attack-lfi` | CWE-22 | CAPEC-126 |
| `characters` | SQL injection in the path | `attack-sqli` | CWE-89 | CAPEC-66 |
| `characters` | HTTP header injection: CR or LF in the path | `attack-protocol` | CWE-113 | |
| `characters` | Null byte and other control characters in the path | `attack-protocol` | CWE-158 | |
| `characters` | Other invalid characters in the path | `attack-protocol` | CWE-20 | |
| `not-a-url` | Malformed requests of crawlers, not an attack | | | |
| `scan` | Forced browsing: backup files | `attack-lfi` | CWE-530 | CAPEC-87, OAT-014 |
| `scan`, `scan-root` | Forced browsing, restricted file access | `attack-lfi` | CWE-552 | CAPEC-87, OAT-014 |
| `scan` | Server-side request forgery: the cloud metadata address | `attack-ssrf` | CWE-918 | CAPEC-664 |
| `software:<name>` | Forced browsing for other software | | CWE-425 | CAPEC-87, OAT-014 |
| `system` | Admin interface restriction: the ZMI, Plone's tools | | CWE-749 | CAPEC-1 |
| `query-system` | The same, through a parameter name | | CWE-749 | CAPEC-1 |
| `query-system` | The same, hidden with URL encoding | `attack-protocol` | CWE-177 | |
| `body-system` | The same, through a field of a form in the body | | CWE-749 | CAPEC-1 |
| `body-system` | The same, hidden with URL encoding | `attack-protocol` | CWE-177 | |
| `query-catalog`, `body-catalog` | Authorization bypass: the security filter of the catalog in a query, also in the JSON of the REST API | | CWE-639 | |
| `query-encoded`, `body-encoded` | Protocol enforcement: URL encoding abuse in a value, and JSON escapes in the query string and in JSON | `attack-protocol` | CWE-177 | |
| `body-charset` | Protocol enforcement: the charset of a form, JSON in UTF-16 or UTF-32 | `attack-protocol` | CWE-172 | |
| `body-size` | A form or JSON body too big to read | `attack-protocol` | CWE-770 | |
| `body-depth` | Uncontrolled recursion: JSON nested too deep | | CWE-674 | CAPEC-230 |
| `classic-ui` | Attack surface reduction: `/ClassicUI` on a Volto site | | CWE-749 | |
| `query-attack` | SQL injection (SQLi) | `attack-sqli` | CWE-89 | CAPEC-66 |
| `query-attack` | Cross-site scripting (XSS) | `attack-xss` | CWE-79 | CAPEC-63 |
| `query-attack` | Log4Shell (RCE) | `attack-rce` | CWE-917 | CVE-2021-44228 |
| `query-attack` | Null byte and other control characters | `attack-protocol` | CWE-158 | |
| `query-attack` | Server-side template injection (SSTI) | `attack-ssti` | CWE-1336 | |
| `query-attack` | PHP-CGI argument injection (RCE) | `attack-injection-php` | CWE-78 | CVE-2024-4577 |
| `query-attack` | OS command injection (RCE) | `attack-rce` | CWE-78 | CAPEC-88 |
| `query-files` | Path traversal, local file inclusion (LFI) | `attack-lfi` | CWE-22 | CAPEC-126 |
| `b_start` | Input validation: not an integer | | CWE-20 | |
| `b_start` | HTTP Parameter Pollution (HPP) | `attack-protocol` | CWE-235 | CAPEC-460 |
| `sort_on` | Input validation (allowlist of characters) | | CWE-20 | |
| `api-endpoint` | Forced browsing: an endpoint of the REST API that Volto doesn't use | | CWE-425 | CAPEC-87, OAT-014 |
| `api-method` | Method enforcement (allowlist of methods per endpoint of the REST API) | `attack-generic` | CWE-749 | |
| `api-query` | Input validation: the query parameters of a call of the REST API | | CWE-20 | |
| `api-batch` | Resource exhaustion: more than 1000 items, or full objects in a search, for a visitor | | CWE-770 | OAT-015 Denial of Service |
| `api-content-type` | Protocol enforcement (restricted content types): a body of the REST API that is not JSON | `attack-protocol` | CWE-436 | |
| `api-body-size` | A body of the REST API bigger than that call needs | `attack-protocol` | CWE-770 | |
| `api-body-json` | A body of the REST API that is no JSON object or array, or a PATCH or PUT without one | | CWE-20 | |
| `api-body-keys` | Mass assignment: other keys in what a visitor sends | | CWE-915 | |
| `api-csrf` | Cross-site request forgery: a change through the REST API with the login cookie of Classic UI, from another site or subdomain | | CWE-352 | CAPEC-62 |
| `api-anonymous` | Attack surface reduction: the REST API without a token or login cookie, except what a visitor uses | | CWE-306 | OAT-014 Vulnerability Scanning |
| `ratelimit` | Rate limiting per client IP address | | CWE-770 | OAT-015 Denial of Service |
| `ratelimit-login` | Rate limiting of logging in | | CWE-307 | OAT-008 Credential Stuffing |
| `ratelimit-mail` | Rate limiting of the contact form and password resets | | CWE-799 | OAT-017 Spamming |
| `ratelimit-users` | Rate limiting of registering | | CWE-799 | OAT-019 Account Creation |
| `ratelimit-comments` | Rate limiting of comments | | CWE-799 | OAT-017 Spamming |
| `ratelimit-search` | Rate limiting of full-text search by visitors | | CWE-770 | OAT-015 Denial of Service |
| `allowed` | Not blocked: a rule was skipped by the allow list | | | |

Without a log line of their own: IP spoofing protection (a forged
`X-Forwarded-For`, CWE-348), access control for PURGE and BAN (IP allowlist),
and no authenticated content in the shared cache (CWE-524).

Covered by Varnish and Traefik themselves (`tests/protocol.vtc` checks the
part of Varnish):

- **Request smuggling** (CWE-444): `Content-Length` together with
  `Transfer-Encoding`, two different `Content-Length` headers, and any
  `Transfer-Encoding` other than `chunked` get a 400 from Varnish.
- **Invalid headers** (CWE-113): a CR, a control character or DEL in a
  header, a space in a header name, two `Host` headers: a 400.
- **Header size**: a header over 8 KB (`http_req_hdr_len`), more than 32 KB
  of headers (`http_req_size`) or more than 64 headers (`http_max_hdr`): a
  400.
- **Host** (CWE-644): Traefik routes only the host names of the site, and
  Varnish caches per host.  Plone gets its host from the VirtualHostMonster
  rewrite, not from the request.  Volto builds its links from the `Host`
  header unless `RAZZLE_API_PATH` is set: set it, as the examples do.
- **Headers that override the URL or method** (`X-Original-URL`,
  `X-Rewrite-URL`, `X-HTTP-Method-Override`): neither Zope, plone.restapi
  nor Volto reads them.  `X-Forwarded-Host`, `X-Forwarded-Proto` and the
  like are replaced by Traefik on the public entrypoint, which trusts no
  one (no `trustedIPs`).

Not covered:

- **Attacks in JSON values and other headers.**  The rules look for
  Plone's own weak spots in JSON, not for SQL injection or cross-site
  scripting in general: the blocks of Volto hold rich text, which would
  give false positives.  Plone's catalog is no SQL database.  Of the
  headers, the `User-Agent` and `Referer` are checked for attacks.
- **DDoS.**  The rate limit stops small application layer (L7) floods from a
  few addresses, not a distributed or volumetric (L3/L4) attack.
- **Vulnerabilities themselves.**  A rule makes a hole harder to reach; keep
  installing the security updates of Plone.

## Supported extensions

### Matomo AI Tracker

`matomoaitracker.vcl`, for sites that track AI bots in Matomo with
[collective.matomoaitracker](https://github.com/collective/collective.matomoaitracker):

- The add-on's `varnish/matomoaitracker.vcl`, unchanged, of the release in the
  image label `io.github.collective.matomoaitracker.version`.  Use the
  add-on, its shipper and varnishncsa images of that release.
- `matomoaitracker_recv` writes `ai-bot:<category>` to the Varnish log for AI
  bots, including AI agents that browse with a real browser and sign their
  requests (`Signature-Agent`, Web Bot Auth) as `agent`, and answers `@@matomoaitracker` with a 404;
  `matomoaitracker_backend_fetch` keeps the classification from the backend.
  Call them after `plone_detect_client_ip` and before `plone_block_junk`, so
  AI bots that ask for junk are logged too:

  ```vcl
  include "matomoaitracker.vcl";          # after the plone includes

  sub vcl_recv {
      set req.backend_hint = traefik;
      call plone_detect_client_ip;
      call matomoaitracker_recv;
      call plone_block_junk;
      ...
  }

  sub vcl_backend_fetch {
      call matomoaitracker_backend_fetch;
      call plone_forward_client_ip;
  }
  ```

  The add-on's `examples/plone-varnish/` has the whole stack.

### CSP reporting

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

## Plone settings

Varnish only caches what Plone allows, so the caching settings decide how
much it does.  Tried with Plone 6.2 (see the examples):

- A new Classic UI site does not have plone.app.caching installed: install
  it in Site Setup → Add-ons first.
- In Site Setup → Caching, import the profile "With caching proxy", enable
  caching and purging, with caching proxy `http://varnish:80` (the Varnish
  service, directly, not through Traefik), and leave "Virtual host rewriting
  takes place in front of the caching proxy" off: the rewrite happens behind
  Varnish.
- That profile caches resources (a year), files and feeds (a day) in
  Varnish, but not pages: `plone.content.itemView` and
  `plone.content.folderView` get `weakCaching`, which is `private`.  Map
  them to `moderateCaching` to cache pages too.
- Plone only purges the content types in "Content types to purge" (File,
  Image and News Item by default).  Add the types whose pages you cache, or
  an edited page stays old in Varnish until its TTL ends.

## Deploys

A deploy can change anything on a page: the theme, translations, templates,
JavaScript.  So empty the whole cache after each deploy of the backend or the
frontend, as the last step, when all old containers have stopped:

```
docker exec <varnish container> varnishadm ban "obj.status != 0"
```

That is every page and file, of every site behind this Varnish.  The first
visitors after it wait for Plone, so deploy outside office hours.

## The image

Varnish refuses VCL with a subroutine that is never called, so once you
include a file you have to call all of its `plone_*` subroutines.  That is on
purpose: forgetting `plone_forward_client_ip` or `plone_ratelimit` is a
compile error, not a hole you find later.

The image, with your `default.vcl` on top:

```dockerfile
FROM ghcr.io/zestsoftware/plone-varnish:1
COPY etc/varnish.vcl /etc/varnish/default.vcl
```

or use the image as it is, with `default.vcl` as a bind mount
(`./varnish.vcl:/etc/varnish/default.vcl:ro`) or a Swarm config with target
`/etc/varnish/default.vcl`.

Tags: `1.2.3`, `1.2`, `1`, only for releases.  Pin a release; Dependabot or
Renovate opens the update.

The official varnish image is rebuilt for Varnish and Debian security
updates.  Every night CI checks whether the image of the latest release is
still built on the current base image.  If not, it rebuilds the image from the
release tag, tests it and pushes it under the same tags.  So a tag does not
always give the same image: pin it with its digest
(`ghcr.io/zestsoftware/plone-varnish:1.2.3@sha256:...`) and Renovate or
Dependabot also opens a pull request for the rebuild.  Older releases are not
rebuilt.  To rebuild by hand: Actions, "Rebuild", "Run workflow" with
"force".

## Development

```
make test
```

builds the image, runs the varnishtest cases in `tests/` and compiles the
`default.vcl` of both examples.  Needs Docker.

## Release

Each change gets a news fragment in `news/`, named after its issue and the
kind of change: `news/<issue>.<type>`, such as `news/32.bugfix`.  The types
are `breaking` (a site has to do something), `feature`, `bugfix`,
`documentation` and `internal`.  One or two sentences in Markdown, for
maintainers; towncrier adds the link to the issue.

Before a release, add a section to `RELEASE_NOTES.md`: what the release
means for a site, in plain terms, and what a site has to do.  `make release`
stops when the version in `version.txt` has no section there.  Then, on an up
to date `main` or support branch (`1.3.x`):

```
make release
```

This runs `uvx --from zest.releaser --with zestreleaser.towncrier fullrelease`
([zest.releaser](https://zestreleaser.readthedocs.io/),
[towncrier](https://towncrier.readthedocs.io/)).  It takes the version from
`version.txt` (`1.1.0.dev0` becomes `1.1.0`), puts the news fragments in
`CHANGES.md` under that version and removes them, commits, tags (`1.1.0`, no
`v`), goes back to development (`1.1.1.dev0`) and pushes.  This is no
Python package, so it builds and uploads nothing.

A new release of collective.matomoaitracker that changes
`varnish/matomoaitracker.vcl` needs a release here:
`make update-matomoaitracker VERSION=<release>` takes the file from PyPI and
sets the version in the `Dockerfile`; CI checks that they match.  The same
for `vcl/csp-reporting.vcl` of plone-csp-reporting:
`make update-csp-reporting VERSION=<release>` takes it from GitHub.  On the tag, CI checks that the
tag matches `version.txt`, tests, and pushes the image with the tags
`1.1.0`, `1.1` and `1`.

## License

MIT, see [LICENSE.md](LICENSE.md).  `plone/caching.vcl` is based on the VCL of
the cookieplone templates (MIT) and plone.recipe.varnish (BSD).
