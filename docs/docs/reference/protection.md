---
myst:
  html_meta:
    "description": "Every rule of plone_block_junk and plone_ratelimit."
    "property=og:description": "Every rule of plone_block_junk and plone_ratelimit."
    "property=og:title": "`plone/protection.vcl`"
    "keywords": "Plone, Varnish, plone-varnish, `plone/protection.vcl`"
---

# `plone/protection.vcl`

A site includes only `plone/protection.vcl`.  It has the allow list and the
log, and includes the rules from `plone/waf/`:

| File | Subroutines |
|---|---|
| `junk.vcl` | `plone_block_junk` |
| `path.vcl` | `plone_detect_software`, `plone_block_junk_system`, `plone_block_junk_path` |
| `api.vcl` | `plone_block_api`, `plone_block_api_anonymous`, `plone_block_api_query`, `plone_block_api_body` |
| `query.vcl` | `plone_block_junk_query` |
| `body.vcl` | `plone_block_junk_multipart`, `plone_block_junk_body`, `plone_block_junk_json_parse`, `plone_block_junk_json` |
| `login.vcl` | `plone_block_login` |
| `ratelimit.vcl` | `plone_ratelimit`, `plone_ratelimit_log` |

- `plone_block_junk`: answers scanners and junk without the backend.  It looks
  at the path, and in the query string at `b_start` and `sort_on`, which Plone
  itself parses, and at the syntax of attacks.
  - 414 for a URL longer than 8192 characters (`waf:url-length`), the
    limit of a request line in Apache and nginx.  Varnish itself takes up to
    32 KB (`http_req_size`), but the rules copy the query string several
    times, and for a longer one the VCL failed: a 500 when
    `workspace_client` (96k) ran out, a 503 at `pcre2_match_limit`.  Up to
    8192 the copies fit with the headers of a browser and 2 KB of cookies.
    A URL made for the most copies (`SearchableText` and every name with
    `%3A`) fits up to about 7000 characters; a longer one gets a 503, and
    doesn't reach Plone.
  - 400 for search text longer than 500 characters (`waf:search-length`), in
    `SearchableText` in the query string of any URL and in a criterion
    `SearchableText` of `@querystring-search` (its body, and the query of
    GET, with `"i"` before `"v"` as Volto sends it).  Characters, not bytes:
    a UTF-8 character or JSON escape counts as one.
  - 400: invalid UTF-8 (a server error in Zope), a dot segment in the path
    (`/./` or `/../`, also as `%2e`, and also after an allowed path or
    software: Zope resolves it, browsers never send one), path traversal
    (also encoded twice, `%252e%252e%252f` or `%252e%252e/`) and `/etc/passwd`,
    `/etc/shadow` and `/etc/hosts`, SQL injection after
    an apostrophe in the path (`'%20union%20select%201`, `'OR(SLEEP(8))`), an
    event handler or `alert(document.domain)` that calls something
    (`help'onmouseover=alert(document.domain)`), a shell command after a
    semicolon or `$(`, also encoded (`%3Bcurl%20...`),
    characters that are never in a Plone path (double quotes, `<>`, backslash,
    `{}`, `|`, `^`, backtick, `==`, `&&`: JavaScript and escaped JSON cut out
    of bundles and Volto pages; encoded control characters such as the line
    breaks `%0D%0A` of header injection), a letter, digit, `_` or `/` URL
    encoded in the path (`/%70ortal_skins`, `/x%2fmanage_main`: Zope decodes
    them, browsers never encode them; `waf:encoded`, also on an allowed path,
    but not for allowed software), SQL delays, `union select`, Log4j lookups (also
    nested: `${${lower:j}ndi:`) and Shellshock (`() { :; };`) in the user
    agent, a
    `b_start:int` that is not an integer, `b_start` given more than once or as
    a list (`b_start:int:list`), and a `sort_on` with anything but letters,
    digits and `_` (SQL injection).
  - 400 in the query string: the syntax of an attack (SQL injection, scripts,
    Log4j lookups, also nested, control characters), also in
    `SearchableText`; path
    traversal, `/etc/passwd`, `/etc/shadow`, `/etc/hosts`, `/etc/group`,
    `win.ini`, `file://`, the cloud metadata address (`169.254.169.254`,
    also in `[::ffff:...]` or as a number, `metadata.google.internal`,
    `100.100.100.200`) and `gopher://` or `dict://` (SSRF), any delay such as
    `sleep(if(...))` or `||pg_sleep(1)`, `union select` with a tab, a line
    break or an encoded comment between the words (`UNION%09SELECT%09*`,
    `%2f**%2funion%2f**%2fselect`), an event handler or
    `alert(document.domain)` without a tag (`onload=alert(`), template
    injection (`{{7*7}}`, `${7*7}`, `#{7*7}`, `{{groovy}}`, `{{async}}`),
    PHP-CGI arguments (CVE-2024-4577: a soft hyphen
    `%AD` starting a parameter name, `allow_url_include`,
    `auto_prepend_file`) and shell commands (`|id`, `;wget`, `$(id)`,
    `` `id` ``, `;sleep 5`, `|echo ...`, also with `$IFS` or a redirect after
    the name, not a word such as `;idea`) in every other parameter.  Visitors can search for words that
    attacks use too, such as `union select`, `<script>` or
    `../../etc/passwd`, in `SearchableText` and in a criterion
    `SearchableText` of GET `@querystring-search` (Volto's search block with
    `querystringSearchGet`).
  - 400 for a letter, digit or `_` URL encoded in the value of a parameter,
    or a JSON escape of one (`\u0061`, `%5Cu0061`), except in
    `SearchableText` (`waf:query-encoded`): it hides a name from the other
    rules (`%61llowedRolesAndUsers_range`).  A line `query:<path>` in the
    allow list switches this off, but not in the value of a sort parameter or
    a `query.*` criterion (`sort_on:list=%54itle`).
  - 400 for a parameter name with `:method` or `:action` together with a
    tool of Plone or Zope (`/?portal_setup/manage_doImport:method=1`,
    `/?:action=acl_users/manage_main`: Zope publishes what the parameter
    names) or with an encoded letter, digit or `_`, and for any parameter
    name with an encoded letter, digit or `_` (`waf:query-system`).  The allow
    list can't switch this off.
  - 404 anywhere: segments starting with a dot, also encoded as `%2e` (except
    `/.well-known/`),
    extensions that are never Plone content (`.php`, `.yml`, `.env`, `.log`,
    `.conf`, `.tfstate`, `.pem`, `.axd`, backups, ...), copies of such files
    (`index.php.txt`, `database.sql.gz`) and rotated logs (`mail.log.1`),
    `node_modules`, `phpinfo`, secrets such as `id_rsa`, `htpasswd`,
    `web.config`, `kubeconfig`, key files (`production.key`), SQLite
    databases (`db.sqlite`) and Django settings (`settings/production.py`),
    Postman collections, key and credential files of mail, payment and cloud
    services (`sendgrid.json`, `stripe-keys.json`, `env.json`, a Google
    service account), private keys below `/ssl`, `/certs` or `/private`,
    backups in folders (`/backup/backup.zip`) and `.wpress`, the files of a
    Node or PHP project below the root (`/app/package.json`,
    `/vendor/composer/installed.json`), the ALFA webshell, the cloud metadata address
    `169.254.169.254` (SSRF probes), and "links" that crawlers cut out of CSS, SVG
    and fonts (SVG path data, glyph names, comma lists), and a segment that
    is only `*` or `%2A`, which Zope replaces with the first part of the host
    name.
  - 404 only in the root: archives and compressed files (but the sitemaps,
    `sitemap.xml.gz`), shell scripts, `package.json` and other build files,
    `Makefile` and friends, `*.config.js`, source maps, the runtime
    configuration of JavaScript apps (`env.js`, `config.js`, `settings.js`,
    `aws-exports.js`), credential files (`auth.json`, `client_secrets.json`,
    `env.txt`, `serviceAccountKey.json`, `GoogleService-Info.plist`), code
    and configuration below `/config/`, and paths of
    software that is not known (`/evox/`, `/odinhttpcall…`).  Deeper in the
    site such files may be uploads by editors.
  - 404 for other software that scanners look for: its login pages, admin
    interfaces and APIs, each with its own name, logged as
    `waf:software:<name>`.  {ref}`protection-software` lists them all.  The
    name of an app in the root (`/jenkins`, `/grafana`, `/solr`) is blocked
    by itself, with all below it; a site with a page of that name allows its
    path (see {doc}`/how-to-guides/false-positives`).  Ordinary words and
    names (`/manager`, `/vpn`, `/debug`, `/hudson`, `/telescope`, `/sdk`) are
    blocked only with the paths of that software below them.
  - 404 for two views of Plone add-ons that nobody needs from outside,
    logged as `waf:addon:<name>`: `metrics` of collective.prometheus and
    `captcha-verify` of eea.kitkat, see {ref}`protection-addon-views`.
  - 404 for the ZMI (`manage_main` and the other `manage` methods) and the
    tools of Plone and Zope (`portal_*`, `acl_users`, `MailHost`, ...),
    anywhere in the path, logged as `waf:system`.  In the root of the site
    (or of `/ClassicUI`) a few views on them stay open: the redirect to the
    login form (`acl_users/credentials_cookie_auth/require_login`), the
    control panels Actions and Configuration Registry, the traceback of an
    entry in the Errors control panel, and single sign-on in Classic UI,
    right below its plugin (`/acl_users/oidc/callback`): `login`,
    `require_login`, `callback`, `logout` and `backchannel-logout` of
    pas.plugins.oidc, and `sls`, `acs`, `slo`, `logout`, `metadata` and
    `require_login` of wcs.samlauth, each only with the method it is called
    with (`POST` for `acs` and `backchannel-logout`, `GET` for the others).
    Not below Plone's own plugins for logging in (`credentials_*`,
    `session`): `credentials_cookie_auth/login` logs in with the password in
    the query string.
  - 405 for CONNECT, TRACE and TRACK, and for WebDAV: every method but GET,
    HEAD, POST, OPTIONS, PUT, PATCH and DELETE, and PUT, PATCH, DELETE and
    OPTIONS outside the REST API (`/++api++`, or a request whose `Accept`
    has `application/json` as its only media type, as plone.rest decides:
    case-sensitive, parameters allowed).  A CORS preflight, which is OPTIONS
    with both `Origin` and `Access-Control-Request-Method`, is open on every
    path, also with the query string of the request it is for.  A
    load balancer that checks the site with a plain OPTIONS (the default of
    `option httpchk` in HAProxy) gets a 405 too: let it use GET or HEAD.
  - 400 for a request with a `Next-Action` header: React2Shell
    (CVE-2025-55182), an exploit for Next.js.  Plone and Volto don't use the
    header.
  - 404 for `++api++` followed by a name (`/++api++x/@search`): plone.rest
    ignores it and takes the request for the API, but the rules for the API
    would not.
  - 415 for a `Content-Type` with a byte above `7F`: Zope strips the bytes
    `A0` and `85` from the type, as Python does, and would read a form that
    the rules for the body skip.  Browsers send the type in ASCII.
  - 415 for XML-RPC: a POST with `Content-Type: text/xml`.
  - 400 for `allowedRolesAndUsers` in the query string (except in
    `SearchableText`): the security filter of the catalog, which
    `allowedRolesAndUsers_range=min` turns off in `/@search` (Plone Security
    Hotfix 20261215).  Plone and Volto never send it.
  - 400 for searches that give a server error in every current Plone
    release, until the fixes upstream are released (virtual patches).
    Plone and Volto never send them.  The first four also in a form in the
    body (urlencoded or multipart, as a POST to `@@search`), which Zope reads
    like the query string:
    - `waf:sort_on-text`: `sort_on` on a text index, `Title`,
      `Description` or `SearchableText` (a `CatalogError`), in the query
      string of any URL, also with a converter (`sort_on:list=Title`,
      `sort_on:tokens=sortable_title+Title`) or repeated, and in the JSON of
      `@querystring-search` (`"sort_on": "Title"`, also in a list).
      Other names that are no index, such as `title`, are dropped by Plone.
      Fixed in [plone/Products.CMFPlone#4440](https://github.com/plone/Products.CMFPlone/issues/4440).
    - `waf:sort-param`: the other sort parameters the catalog fails on, in
      the query string of any URL.  ZCatalog's other spelling `sort-on`,
      `sort-order` and `sort-limit`, which the catalog reads before
      `sort_on` (`@search` passes it on; a `CatalogError` for any name that
      can't sort).  `sort_order` or `sort_limit` with a converter or a record
      (`sort_order:list:int=1`, `sort_order.x:records=a`): the catalog takes
      only text as an order.  And a criterion on a sort parameter
      (`query.i:records=sort-on` for `@@querybuilder_html_results`, and
      `"i": "sort-on"`, `"sort_limit"` and the like in the JSON of
      `@querystring-search`).  Fixed in part in
      [plone/Products.CMFPlone#4441](https://github.com/plone/Products.CMFPlone/pull/4441),
      see [#127](https://github.com/zestsoftware/plone-varnish/issues/127).
    - `waf:operator`: `<index>.operator` (also `:record`) with a value other
      than `and` or `or`, a `ValueError` in the catalog.
      Fixed in [plone/plone.restapi#2116](https://github.com/plone/plone.restapi/issues/2116).
    - `waf:SearchableText`: `SearchableText` more than once, or as a list
      (`:list`, `:tokens`, `:lines`) or a record, which `@search`,
      `@@search` and `@@ajax-search` can't read.  Once in the query string
      and once in a form in the body counts as twice: Zope adds them up.
      Fixed in [plone/plone.restapi#2116](https://github.com/plone/plone.restapi/issues/2116).
    - `waf:querystring-query`: in the body of `@querystring-search` and the
      `query` of GET, a `query` that is no list of criteria (`"x"`, `1`,
      `[1]`, `["x"]`, `{"a": 1}`); in the body each item must be an object
      (`[{…}, 1]`), in the query of GET only the first.  Fixed in [plone/plone.restapi#2116](https://github.com/plone/plone.restapi/issues/2116).
    - `waf:querystring-value`: there, a criterion value `v` that its
      operation `o` can't use: an object, or a list with a list or object
      among its items, for `selection.*`, `string.is`, `string.isNot`,
      `string.contains`, `list.contains`, `reference.is` and the four
      relative dates; any list or object for `string.relativePath`; any list
      or an object with a key for `string.path` and `string.absolutePath`.
      The other operations ignore the value or catch the error.  Volto sends
      a string, a number or a list of strings.  In the query of GET: an
      object, or a list with a list or object, whatever the operation.
      Fixed in [plone/plone.app.querystring#224](https://github.com/plone/plone.app.querystring/issues/224).

    Not blocked, as Varnish can't judge them without knowing the indexes of
    the site: a value that an index can't use (`created=notadate`), search
    text that the text index can't parse (`SearchableText=foo AND`), or an
    operation that the index doesn't support.  They stay server errors,
    uncached and rate limited.

    In the body these rules read the JSON with recursive subroutines.  A
    query with more than about 200 criteria is too big for that, and gets
    the 400 too.  In the URL the same subroutines would exceed
    `pcre2_match_limit` (a 503 from Varnish), so the query of GET gets the
    simpler checks.
  - A form in the body (a POST, PUT or PATCH that is urlencoded,
    `multipart/form-data`, or has no `Content-Type`) is read too, because
    Zope reads its fields like those of the query string:
    `plone_utils/deleteObjectsByPaths:method=1` in a body calls the tool just
    the same.  400 for any field with `:method` (only the ZMI has those,
    and it is used on the backend itself), for a field with `:action`
    together with one of Plone's tools, a view of
    {ref}`protection-addon-views` or an encoded letter (Plone's
    portlet and content rule forms use `:action` with a view; in multipart:
    any part named with `:method` or `:action`), and for
    `allowedRolesAndUsers` (in multipart: as the name of a part, or at the
    start of its value).  In an urlencoded form also 400 for a field name
    with a letter, digit or `_` URL encoded (`waf:body-system`), for such a
    character in a value (`waf:body-encoded`), and for a service of
    plone.rest by its view name in a field with `:action`
    (`POST_application_json_@workflow/publish:action=1`, `waf:api-service`);
    415 for a charset other than UTF-8, ASCII or
    Latin-1, of the form or of a part of a multipart form, which would hide
    the names and values of the fields.
  - 400 for a multipart form that Zope can't read, which gives a
    `BadRequest` or a server error in Plone:
    - `waf:body-multipart`: not one `boundary` in its `Content-Type` that
      the rules can read as Zope does (a token, or printable ASCII in quotes
      without a backslash, with no quote in front of the parameter), no
      body, the first boundary not at the start of the body or right after a
      CRLF, or something else than a CRLF after a boundary (such as only a
      line feed).
      Other lines in front of the first boundary are fine.
    - `waf:body-multipart-header`: a part without
      `Content-Disposition: form-data`, a line that is no header, a control
      character or half a line break in a header, the name of a field or file
      not in UTF-8, a `Content-Length` that is not a number, or more than 8
      headers, 32 lines, or 4224 characters in a line.
    - `waf:body-multipart-end`: cut off, without the last boundary.

    A form that is right but too big for Zope (more than 1024 parts, or more
    than 1 MB in small fields) still goes to Plone.
  - The JSON of an API request is read too: plone.restapi reads any body of
    an API request as JSON, whatever its `Content-Type`, and the field
    `data` of a multipart form.  400 for a JSON string that starts with
    `allowedRolesAndUsers` (in a query posted to `@querystring-search`), and
    for a letter, digit or `_` as a JSON escape (`\u0061`), which would hide
    it.  The rules for forms don't apply to JSON, and these look at the JSON
    only, not at the text in it: a page about the catalog or about JSON
    escapes can be saved, unless a text in it starts with
    `allowedRolesAndUsers` (a title, or the word formatted as code).  A body
    sent to a view (`@@`) with JSON only in `Accept`, as Classic UI uploads
    files, is no JSON.  A body without `Content-Type`, or an urlencoded
    one, gets both, as Zope reads it as a form.  Not a TUS upload
    (`application/offset+octet-stream`), which is a file.
  - Every body that Python parses as JSON: that of an API request, and an
    `application/json` body on any path (the JWT login of plone.restapi
    parses it).  400 for arrays and objects 100 or more levels deep, read
    from the start of the body as Python does (`[[[[`, `[0,[0,`,
    `{"a":0,"b":{`, and with closed ones between the levels: `[[],[[],`),
    which give a server error in Plone; 415 for JSON in UTF-16 or UTF-32.
  - The REST API (`/++api++`, or a request with `Accept: application/json`),
    on a Volto and a Classic UI site: the endpoints of Volto are open for the
    methods recorded from Volto 19 (`tests/record/volto_calls.md`), 405 for
    another (`DELETE @search`).  Any other endpoint (`@my-service`,
    `@tus-upload`) and a call of a page (`DELETE /++api++/page`) depend on the
    policy: with `basic` they go to Plone, also without a token, with
    `strict` the endpoint gets a 404 and the page only what Volto sends.
    {ref}`protection-policy` compares the two; what follows here is about the
    endpoints that are known, with both policies.  Also open: `GET @inherit`
    of plone.restapi, the behaviors a page inherits from above it, which Volto only asks for as an expander
    of the content (`?expand=inherit`) but add-ons call
    (volto-eea-website-theme, volto-footer), also for visitors.  Single
    sign-on in Volto (volto-authomatic): `GET` and `POST @login-oidc` and
    `GET @logout-oidc` of pas.plugins.oidc, `GET` and `POST
    @login-authomatic` of pas.plugins.authomatic, with the provider after
    them (`@login-oidc/keycloak`), for visitors too.  And the endpoints of the form block (volto-form-block
    with collective.volto.formsupport), as volto-form-block calls them:
    `POST @submit-form` and `POST @validate-email-address` (of
    collective.volto.otp) for visitors too, and with a token `GET
    @form-data`, `GET @form-data-export` and `DELETE @form-data-clear`.  A
    site without it gets a 404 from Plone.  Without a token or login cookie, 401 for everything but what a
    visitor uses: reading pages, navigation, search, listings, vocabularies
    and comments, `@site`, the registration form and inherited behaviors
    (`@inherit`), and what {ref}`protection-addons` opens for visitors; and posting a comment,
    the contact form, registering, a password reset and logging in, sending
    a form of the form block and asking a code for it by mail, the public
    key of hCaptcha (`GET @hcaptcha`, for a contact form with a captcha),
    and the list of login providers (`GET @login`, for SSO) and logging in
    with one.  Plone's permissions
    still decide: the token is only checked to be there, so a forged one also
    lifts the limits for visitors below (1000 items, the search limit).
    Views (`@@images`) are no endpoints, and Classic UI asking JSON of its
    pages and views is left alone; but a service called by its view name
    (`@@GET_application_json_@search`, as plone.rest registers it) gets a
    404.  The endpoints of the add-ons in {ref}`protection-addons` are
    let through in the same way: only what their client uses.
  - Per call of the REST API, for the endpoints of Volto and of the add-ons
    in {ref}`protection-addons`, and with `strict` also for pages (what
    `basic` checks on a page or another endpoint is in
    {ref}`protection-policy`): the query parameters that Volto sends to that
    endpoint (`@search` takes any index, as Volto's search page passes on its
    own query string; `@search`, `@vocabularies`, `@sources`, `@sharing` and
    `@groups` take any name, as Volto puts the typed text in the URL without encoding
    it, so `tom & jerry` turns `jerry` into a name; an encoded letter, digit
    or `_.-` in a name is blocked everywhere; an encoded `:` counts as a `:`,
    up to three in a name, as plone.restapi writes `b_size%3Aint` in its
    batch links), and none on a POST, PUT, PATCH or DELETE; integers for
    `b_size`, `b_start`, `limit`, `sort_limit` and depths, only `block_id` for `@form-data`
    and `@form-data-export`, only `publicUrl` for `GET @login-authomatic`,
    once, only `expand.inherit.behaviors` for `@inherit`,
    once (plone.restapi gives a server error on a list), with names of
    behaviors separated by commas, `ascending`, `descending` or
    `reverse` for `sort_order`, a flag for `fullobjects` and the like, names
    for `metadata_fields` and `expand`, UIDs for `uids`: 400.  So do a
    converter on `b_size` or `fullobjects` (`b_size:int`), `b_size` twice,
    and `b_size=-1` outside `@vocabularies` and `@sources`.  A visitor gets at
    most 1000 items at a time, also in the query of `@querystring-search`
    (except Volto's image gallery without criteria, which asks for all
    children of its page), and no `fullobjects` in `@search` (400).  The
    query of GET `@querystring-search` may not be encoded twice: plone.restapi
    decodes it once more (400; also a `%` that a visitor types before two hex
    digits in a search there, 50%50, which Plone would change anyway).  A body must be
    JSON (`@aliases` and `@redirects-import` also take a CSV file): 415.  At most 64 KB, except
    where editors upload (content, users, control panels, types, aliases,
    taxonomies, images for the image editor and the EEA's image metadata,
    redirects)
    and copy or move many items, and from a visitor always, but for a form
    of the form block (its attachments come in base64): 413.  What a visitor sends to log in, comment,
    reset a password and the contact form may only have the keys Volto
    sends (the contact form also `captcha`, the token of hCaptcha), with text, numbers, `true`, `false` or `null` as values: 400.
    A form of the form block only `block_id`, `data`, `attachments` and
    `captcha` at the top, with any value (collective.volto.formsupport
    also takes `from` and `subject` from there for its mail), and
    `@validate-email-address` only `email` and `uid`, as text, and a login
    with single sign-on only `qs`, `session` and (`@login-authomatic`)
    `publicUrl`, with text, numbers, `true`, `false` or `null` as values:
    400.  Also
    with a token, as Plone takes a forged one for a visitor.
    JSON for the API is an object or an array, and a PATCH or PUT has a
    body (except PATCH `@workingcopy`), as plone.restapi gives a server
    error on anything else: 400.
  - 403 for a change through the REST API with the login cookie of Classic
    UI (`__ac`) and no token, that a browser sends from another site or
    another subdomain (`Sec-Fetch-Site`): Plone accepts that cookie in the
    API without a CSRF token.  Also to a page with JSON in `Accept` and no
    `++api++`, and to an endpoint in the allow list.  The cookie is `SameSite=Lax` and a JSON body
    needs CORS, but for the cookie another subdomain is the same site.
  - Varnish keeps the body in memory while it reads it, up to 10 MB; a
    bigger form or JSON body gets a 413 (a chunked one, without
    `Content-Length`, a 400).  Volto sends files as JSON, in
    base64: a third bigger than the file.  A site where editors upload
    bigger files raises the limit in its `vcl_init`:

    ```vcl
    sub vcl_init {
        var.global_set("plone_body_limit", "100MB");
    }
    ```

    A body that makes a rule's regular expression fail (its match limit
    or JIT stack) gets that rule's answer, as if it matched: an error
    never lets a body past a rule.
  - 400 for Log4j lookups, Shellshock and SQL injection in the `Referer`,
    as in the user agent.  SQL injection only with whitespace, or `sleep(`
    after an apostrophe: a visitor who searched for `sleep(5)` in Volto has
    that in the `Referer` of the next page.
  - A `Range` with more than one range is removed: Varnish serves one range
    from the cache, but on a pass Zope answers every range, also
    overlapping ones (`bytes=0-,0-,0-` sends the file three times).
    Browsers and video players ask for one.  Two `Range` headers count as
    one with both values, as the WSGI server joins them; so do two
    `Content-Type` or `Accept` headers.
  - 403 for one truncated scraper user agent
    (`Mozilla/5.0 (Windows NT 10.0; Win64; x64)` and nothing more), for user
    agents cut off after `AppleWebKit/537.36` or with `Chrome/` right after
    it (browsers send `(KHTML, like Gecko)` there), the
    Censys scanner, and the user agents of attack tools and their callback
    hosts (sqlmap, Nikto, Nuclei, ffuf, WPScan, Nmap, OpenVAS, LeakIX,
    Burp Collaborator and the like, as in CRS rule 913100).
  - 403 for a `Referer` that is only a host name (`example.com`), which
    scanners send.  Browsers always send a URL with a scheme.

  Not blocked, because a Plone site may have such content: names like
  `test`, `api`, `status`, `health`, `info`, `version`, `mcp`.  The rate limit
  takes care of scanners that try those.

  Each blocked request logs the rule that blocked it: see {doc}`/how-to-guides/blocked-requests`.  A false positive goes in the allow list: see {doc}`/how-to-guides/false-positives`.

  No websockets: `Upgrade` is removed, and nothing is piped.  Plone and
  Volto use none, and a piped connection carries every request after the
  first past all rules.

- `plone_ratelimit`: 100 backend requests per 10 seconds per client, 300 with a
  login cookie or `Authorization`.  Cache hits don't count.  Rejected requests
  get a 429 and are logged as `waf:ratelimit`.  Calls of the REST API that
  cost a client nothing and Plone or others a lot have a limit of their own,
  for every client, logged in or not (Plone treats a forged token as a
  visitor, so a cookie can't buy more; only the search limit is for clients
  without one), logged as `waf:ratelimit-<name>`:
  - `login`: a password, 10 a minute: logging in through the REST API, a
    login form of Classic UI (also as `++view++login`), `__ac_password` in
    the query string or a form of any page, and a JSON body with a login and
    a password anywhere (the JWT login of plone.restapi reads it; a JSON body
    on any path is read for that, up to the limit of the body, with every
    method but `GET`, also `OPTIONS`).  HTTP
    Basic authentication is refused once ten failed in a minute: Plone
    answers 401.  On a public page Plone answers a wrong Basic password with
    the page, as to a visitor, so those guesses only count for the general
    limit; and a script with the right password that gets ten 401s (pages it
    may not see) counts as failing too.  Not single sign-on (the POST of
    `@login-oidc` and `@login-authomatic`, the return to `callback` or `acs`
    below `acl_users`): the provider checks the password, and colleagues
    behind one address log in there at the start of the day;
  - `mail`: the contact form, password resets (not a password change),
    and the codes by mail of the form block (`@validate-email-address`
    mails one to any address typed in), 20 an hour together;
  - `form`: forms of the form block (`@submit-form`), 60 an hour, for a
    registration from one office or school;
  - `users`: registering and adding users, 20 an hour;
  - `comments`: posting comments, 60 an hour;
  - `search`: a full-text search (`@search`, also with a converter, or a
    query of `@querystring-search`) without a token or login cookie, 30 a
    minute (editors search as they type in Volto's object browser).  A
    listing block with a full-text criterion counts too, on every page
    view.  Only `SearchableText`: a search in `Title` or `Description`
    doesn't count.

  A request counts for the login limit and the one of its endpoint apart: a
  login and password in the body of `POST @users` or `@submit-form` count
  for both, and either one used up gives the 429.

  The path counts as Zope reads it (`@login/` is `@login`), and an IPv6
  client counts per /64 of its address (`x-client-key` of
  `plone_detect_client_ip`).  vsthrottle refills the limit all the
  time, so a burst gets a few more than the number.

  Each limit is a setting, `plone_ratelimit_<name>`, set with
  `var.global_set` in the `vcl_init` of the site: a number from 1, `/`, and
  a period with its unit (`ms`, `s`, `m`, `h`, `d`, `w`, `y`).  Spaces
  around them are allowed.  A value that is not that keeps the default, and
  logs `ratelimit-setting: plone_ratelimit_<name> is not <number>/<period>,
  so <default>` with each request that uses it.  `plone_ratelimit_setting`
  of `plone/client.vcl` reads them, also for `plone_deliver`, which counts
  failed HTTP Basic logins.

  | Setting | Default |
  |---|---|
  | `plone_ratelimit_client` | `100/10s` |
  | `plone_ratelimit_auth` | `300/10s` |
  | `plone_ratelimit_login` | `10/1m` |
  | `plone_ratelimit_mail` | `20/1h` |
  | `plone_ratelimit_form` | `60/1h` |
  | `plone_ratelimit_users` | `20/1h` |
  | `plone_ratelimit_comments` | `60/1h` |
  | `plone_ratelimit_search` | `30/1m` |

(protection-login)=

## Logins: public, internal or backend

`plone_allow_login_from`, set with `var.global_set` in the `vcl_init` of the
site, names where logins still work.  Elsewhere it closes every way that
Plone and Zope take a password or a session (`plone_block_login`, called at
the end of `plone_block_junk`).

| Value | Logins work |
|---|---|
| `public` (default) | everywhere |
| `internal` | only for a request straight to Varnish, not through a proxy: not from an address in `plone_proxies`, and with one address in `X-Forwarded-For`.  Varnish doesn't check where it comes from: the firewall limits the port |
| `backend` | only on Plone itself, around Varnish |

Any other value is `backend`, and logs `login-setting:
plone_allow_login_from is not public, internal or backend, so backend` with
each request.  Case doesn't matter.

When logins are closed:

- 404 (`waf:login-off`) for the login forms of Classic UI, password reset
  and registration, also as a view (`@@`, `++view++`, also encoded) and below
  any page: `login`, `login_form`, `login-help`, `failsafe_login`,
  `require_login`, `mail_password`, `mail_password_form`, `passwordreset`,
  `pwreset_form`, `pwreset_finish`, `register`, `join_form`, `new-user`; a
  path segment `acl_users`, where the logins of Classic UI, OIDC and SAML
  return; the REST API endpoints `@login` (also of the Zope root),
  `@login-renew`, `@login-oidc`, `@login-authomatic`,
  `@users/<id>/reset-password`, and `POST @users`.  A path in the allow
  list is not refused by this rule.
- 403 (`waf:login-off`) for an `Authorization` header (Basic, and the
  Bearer token of the REST API), `__ac_name` or `__ac_password` (any name
  that starts with `__ac_`) in the query string or a form, and a `login`
  and `password` in a JSON body.
- The login cookies `__ac` and `auth_token` are removed: the visitor is
  anonymous.

A path with a letter or digit URL encoded (`/log%69n`), and a name that
starts with `__ac_` URL encoded in the query string or a form, already get a
400 from the other rules (`waf:encoded`, `waf:query-system`,
`waf:body-system`).

(protection-policy)=

## Policy: Basic or Strict

`plone_waf_policy`, set with `var.global_set` in the `vcl_init` of the site,
decides about what is not an endpoint of Volto or of an add-on in
{ref}`protection-addons`.  Those two have the same checks with both policies.

| Request | `basic` (default) | `strict` |
|---|---|---|
| Another endpoint (`@my-service`), of the site itself, an add-on or plone.restapi | open, every method, query and body, also for visitors | 404 (`waf:api-endpoint`), unless the allow list has it |
| Below `/++api++`, without `@`: a page, or a service without `@` in its name (`/++api++/my-service`) | open, every method, query and body, also for visitors; 400 for a value of `b_size` and the like that gives a server error, and more than 1000 items for a visitor | only what Volto sends for a page: 405 for `PUT`, 401 for a change without a token, 400 for another query parameter, 415 for a body that is not JSON |
| A view of Classic UI (`/@@my-view`, `/my-view`) | open | open: without `@@` Varnish can't tell a view from a page |
| `metrics` below a page (`/news/metrics`): the view of collective.prometheus, or a page | open | 404 (`waf:addon:prometheus`), unless the allow list has it. In the root it is a 404 with both, see {ref}`protection-addon-views` |

Plone's permissions decide about what is open.  All other rules on this page
apply with both policies, also to these requests: the ZMI and Plone's tools,
attacks in the URL and the body, `waf:api-csrf`, the rate limits.

A line for an endpoint in the allow list (`^api:@my-service$ -> allow-token`)
works with both policies.  Any value other than `basic` or nothing is
`strict`; case doesn't matter.

(protection-addons)=

## Add-ons

`plone_block_api` opens the endpoints of these add-ons, with the methods
that their client uses: their Volto add-on, or their JavaScript in Classic
UI.  A site without the add-on gets a 404 from
Plone.  "Token" means a token or login cookie is needed (401 without), as
for the endpoints of Volto's control panels.  Query parameters: none (400),
unless listed.  A body: JSON, at most 64 KB, unless listed.

These limits are for the endpoints, not for the views of an add-on
(`/@@my-view`, `/my-view`).  Views are open with both policies, and Plone's
permissions decide, except two that are blocked by name, see
{ref}`protection-addon-views`.

| Add-on | Endpoints | Who | Query and body |
|---|---|---|---|
| collective.bbcodesnippets (TinyMCE in Classic UI) | `GET @bbcodesnippets_enabled` | token or login cookie | |
| collective.bookmarks (its Classic UI, volto-bookmarks) | `GET @bookmarks`; `GET`, `PUT`, `POST` and `DELETE @bookmark` | token or login cookie | `GET @bookmarks` only `group`, `GET @bookmark` only `uid` and `group`, each once; a body only `uid`, `group` and `queryparams` (text or `null`), `created` (text, a number or `null`) and `payload` (any JSON). Not `owner`: collective.bookmarks takes it from anyone, so a user would read and fill the bookmarks of someone else |
| collective.glossary (volto-slate-glossary) | `GET @glossary_terms`, `GET @tooltip_terms` | visitors too | |
| collective.imageeditor (volto-image-editor) | `GET @image-editor-settings`, `POST @remove-background` | token | `@remove-background` only `image`, as text (a data URL), up to the body limit (10 MB) |
| collective.taxonomy (volto-taxonomy) | `GET @taxonomy`, `GET @taxonomySchema`; `POST`, `PATCH` and `DELETE @taxonomy` | token | a taxonomy with all its terms: up to the body limit (10 MB) |
| collective.volto.dropdownmenu (volto-dropdownmenu) | `GET @dropdown-menu` | visitors too | |
| collective.volto.secondarymenu (volto-secondarymenu) | `GET @secondary-menu` | visitors too | |
| collective.volto.socialsettings (volto-social-settings) | `GET @social-links` | visitors too | |
| collective.volto.subfooter (volto-subfooter) | `GET @subfooter` | visitors too | |
| eea.api.dataconnector (volto-datablocks) | `POST @connector-data` | visitors too | a body only `form` and `data_query`, with any JSON. Not `GET`, which volto-datablocks doesn't use |
| eea.api.redirector (volto-redirector) | `GET`, `POST` and `DELETE @redirects`, `POST @redirects-import`, `GET @redirects-statistics` | token | `@redirects` only `q`, `b_size`, `b_start` and `search_scope` (`old_url`, `new_url` or `both`), `@redirects-statistics` only `q`; `@redirects-import` a CSV file (`multipart/form-data`), up to the body limit (10 MB) |
| eea.api.versions (volto-eea-versions) | `GET @eea.versions` | visitors too | |
| eea.banner (volto-banner) | `GET @banner` | visitors too | only `development`, a flag, once |
| eea.genai.core (volto-eea-website-theme) | `GET @genai-settings` | visitors too | |
| eea.genai.summary (volto-eea-website-theme) | `POST @image-metadata`, `@image-metadata-regenerate` and `@image-alt` | token | `@image-metadata` and `@image-metadata-regenerate` up to the body limit (10 MB): they may send the image |
| eea.geolocation (volto-widget-geolocation) | `GET @geolocation`, `GET @geodata` | token | |
| eea.kitkat (volto-redmine-helpdesk) | `GET @captchakey`, `POST @captchaverify` | visitors too | `@captchaverify` a body only `solution`, as text |
| eea.plotly (volto-plotlycharts) | `GET @visualization`; `GET @plotly_settings` | `@visualization` visitors too, `@plotly_settings` token | |
| eea.progress.workflow (volto-workflow-progress) | `GET @workflow.progress` | token | |
| eea.volto.policy (volto-eea-website-theme) | `GET @header-settings` | visitors too | |
| eea.zotero (volto-slate-zotero) | `GET @zotero` | token | |

(protection-addon-views)=

### Views that are blocked

These views are open for everyone in Plone, on every page, and nobody needs
them from outside.  They get a 404, logged as `waf:addon:<name>`:

| Name | Add-on | View | Why |
|---|---|---|---|
| `prometheus` | collective.prometheus | `/metrics` in the root, also below `/++api++`; `@@metrics` and `++view++metrics` anywhere; with the policy `strict` also `metrics` below a page (`/news/metrics`) | It shows which URLs cost the most. Prometheus reads it directly from the backend |
| `kitkat` | eea.kitkat | `captcha-verify`, `@@captcha-verify` and `++view++captcha-verify` anywhere | It lets anyone make Plone call the captcha service. The form uses the endpoint `POST @captchaverify`, which stays open |

Only the view itself is blocked, not what is below it.  Named in a parameter
that Zope publishes (`/?metrics:method=1`, or a field with `:action` in a
form), it gets a 400 (`waf:query-system`, `waf:body-system`).

`^addon:<name>$ -> allow` opens the view on its own path.  A page of the site
with the same name is allowed by its path instead (see
{doc}`/how-to-guides/false-positives`).

(protection-software)=

## Other software

Software that is not Plone, which scanners look for.  `plone_block_junk`
answers these paths with a 404, logged as
`waf:software:<name>`.  A site that runs that software next to Plone, behind
this Varnish, allows it with `^software:<name>$ -> allow` (see
{doc}`/how-to-guides/false-positives`).  Paths are in the root of the site,
except those of WordPress, which are blocked anywhere.  Parameters in the
query string count on any path.  A path is blocked
with all below it.  One that ends in `/` needs that `/`: `/telescope/` is
blocked, `/telescope` is not.

| Name | Software | Paths |
|---|---|---|
| `wordpress` | WordPress | `wp-admin`, `wp-content`, `wp-includes`, `wp-login`, `wp-json` and `xmlrpc`, also with `.php`, and `wp-config` (also with an extension), anywhere; `/wordpress`, `/wp`; the parameters `rest_route`, `postie` and `em_ajax` |
| `roundcube` | Roundcube | `/roundcube`, `/webmail/installer`; the parameter `_task` |
| `tomcat` | Apache Tomcat, JBoss, Java web applications | `/manager/html`, `/jmx-console`, `WEB-INF` and `META-INF` anywhere |
| `nacos` | Nacos | `/nacos` |
| `druid` | Druid | `/druid/submitLogin`, `/druid/index.html`, `/druid/login.html`, `/druid/indexer/` |
| `swagger` | Swagger, OpenAPI | `/swagger`, `/swagger-ui` (also `.json`, `.js`, `.html`), `/v2/api-docs`, `/v3/api-docs`, `/openapi.json` |
| `graphql` | GraphQL, GraphiQL | `/graphql`, `/graphiql`, `/graphiql.html`, `/graphql.schema` |
| `struts` | Apache Struts | `/index.action`, `/index.do`, `/login.action`, `/login.do` |
| `router` | Routers | `/goform/`, `/boaform/`, `/gponform/`, `/webui/` |
| `exchange` | Microsoft Exchange | `/owa`, `/autodiscover`, `/ecp/current/`, `/ecp/default.flt`, `/ecp/ddi/` |
| `vpn` | SSL VPN: GlobalProtect, Cisco, Fortinet, Pulse Secure, Citrix NetScaler, SonicWall | `/global-protect/login.esp`, `/global-protect/prelogin.esp`, `/global-protect/portal/`, `/sslmgr`, `/+CSCOE+/`, `/+CSCOT+/`, `/remote/login`, `/dana-na`, `/vpn/index.html`, `/vpn/js/rdx/`, `/vpn/pluginlist.xml`, `/vpns/`, `/sslvpn/login.html`, `/sslvpn/login/login` |
| `umbraco` | Umbraco | `/umbraco` |
| `sitecore` | Sitecore | `/sitecore` |
| `docker` | Docker API, container registries | `/containers/json`, `/images/json`, `/v2/_catalog` |
| `elasticsearch` | Elasticsearch, CouchDB | `/_search`, `/_cat`, `/_all_dbs`, `/_cluster`, `/_snapshot`, `/_nodes`, `/_node`, `/_config`, `/_users` |
| `pprof` | Go's pprof and expvar | `/debug/pprof`, `/debug/vars` |
| `redfish` | Redfish API of server management controllers (iDRAC, iLO) | `/redfish/v1` |
| `jenkins` | Jenkins, Hudson | `/jenkins`; `/hudson/` with `script`, `scriptText`, `credentials`, `api`, `asynchPeople`, `systemInfo`, `computer`, `configure`, `job`, `jobs` or `view/all`; `/systemInfo`, `/computer/(…)/systemInfo` |
| `sharepoint` | SharePoint, FrontPage | `/_vti_…` (`/_vti_bin`, `/_vti_pvt`), `/_layouts` |
| `grafana` | Grafana | `/grafana` |
| `phpmyadmin` | phpMyAdmin | `/phpmyadmin`, `/mysql`, `/dbadmin` |
| `adminer` | Adminer | `/adminer` |
| `atlassian` | Atlassian (Jira, Confluence) | `/rest/applinks/` |
| `apache` | Apache HTTP Server | `/server-status`, `/server-info` |
| `laravel` | Laravel Telescope, Laravel Debugbar | `/telescope/`, `/_debugbar` |
| `symfony` | Symfony profiler | `/_profiler` |
| `jolokia` | Jolokia | `/jolokia` |
| `sidekiq` | Sidekiq | `/sidekiq` |
| `rails` | Ruby on Rails | `/rails/info` |
| `consul` | Consul | `/v1/kv`, `/v1/agent`, `/v1/catalog`, `/v1/acl` |
| `minio` | MinIO, S3 | `/minio/`; the parameter `list-type=2` |
| `vmware` | VMware vSphere | `/sdk/`; a POST to `/sdk` (a site may have a page `/sdk`) |
| `spring` | Spring Boot Actuator, Spring Cloud Config | `/actuator`, `/heapdump`, `/config-server` |
| `solr` | Apache Solr | `/solr` |
| `geoserver` | GeoServer | `/geoserver` |
| `sap` | SAP NetWeaver | `/developmentserver` |
| `kubernetes` | Kubernetes API | `/api/v1/namespaces/` |
| `magento` | Magento | `/magento`, `/app/etc/local.xml` |
| `yii` | Yii debug toolbar | `/debug/default/view` |
| `ipfs` | IPFS gateway | `/ipfs` |
| `gitlab` | GitLab | `/gitlab` |
| `kibana` | Kibana | `/kibana` |
| `sonarqube` | SonarQube | `/sonarqube` |
| `nagios` | Nagios | `/nagios` |
| `zabbix` | Zabbix | `/zabbix` |
| `iis` | Microsoft IIS | `/aspnet_client` |
| `drupal` | Drupal | `/drupal` |
| `joomla` | Joomla | `/joomla` |

Two more names are for the allow list only: `software:webdav` for the 405
of WebDAV methods, and `software:xmlrpc` for the 415 of XML-RPC (see
above).
