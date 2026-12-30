# Release notes

What each release of plone-varnish means for your site, in plain terms: what
is new, what is fixed, and what you may have to do. The full technical list
is in [CHANGES.md](CHANGES.md).

Each release is published as the image
`ghcr.io/zestsoftware/plone-varnish:<version>`, and also as `:<major>.<minor>`
and `:<major>`. If your site uses `:2`, it gets a new release the next time
it pulls the image, so read "Before you update" of each release since the one
you run. With `:2.1` it only gets the releases of 2.1. A new major version is
not published under the tags of the one before: a site on `:1` stays on 1.4
until you change it to `:2`.

A pre-release, such as `2.0.0b1`, is only published under its own version,
to try on a test server: `:2` and `:2.0` follow with the final release.


## 2.1.3, 2026-12-30

**Summary:** a new setting closes the logins on the public site, so editors
log in only on Plone itself. More requests of scanners
get "Not found". A cache in front of Varnish no longer stores a "Forbidden"
page and shows it to every visitor.

Image: `ghcr.io/zestsoftware/plone-varnish:2.1.3`, also `:2.1` and `:2`

### Before you update

- **Does your site have files with names like those of other software?**
  After the update these get "Not found": key files of mail, payment and
  cloud services (`sendgrid.json`, `stripe-keys.json`, `env.json`), private
  keys below `/ssl`, `/certs` or `/private`, backups such as
  `/backup/backup.zip` and `.wpress` files, `package.json` or
  `composer/installed.json` below the root, `WEB-INF` and `META-INF`,
  `/debug/vars`, `/redfish/v1` and `/config-server`. Visitors of an ordinary
  Plone site never ask for these. To keep one, add its path to your allow
  list, as in
  [Allow what is blocked by mistake](https://zestsoftware.github.io/plone-varnish/how-to-guides/false-positives.html).

- **Nothing else to do.** Logins stay open until you change the setting.

### New

- **Close the logins on the public site.** With
  `var.global_set("plone_allow_login_from", "backend");` in `vcl_init`,
  nobody logs in through Varnish: editors log in only on Plone itself, at an
  address that only the internal network or a VPN reaches. Through Varnish
  the login forms, password reset and registration get "Not found", and a
  password or login token sent anyway gets "Forbidden". For a setup with a
  proxy of your own at the edge, `internal` still allows logins straight to
  Varnish. If your site has its own VCL for this, you can remove it. See
  [Close the logins on the public site](https://zestsoftware.github.io/plone-varnish/how-to-guides/logins.html).
- **More scanners get "Not found":** the files above, from 20 days of the
  logs of a real site.
- **Requests that try to make your server fetch an internal address get
  "Bad Request":** the address of the cloud metadata service, or a
  `gopher://` or `dict://` link, in a parameter of the address (not in a
  search text).

### Fixed

- **A cache in front of Varnish no longer shows an error page to every
  visitor.** The error pages of Varnish itself ("Forbidden" for a blocked
  scanner, "Too Many Requests", "Not found") now say they must not be
  stored. Before, a caching proxy stored the "Forbidden" a scanner got for the
  home page, and served it to everyone.

Details: [#165](https://github.com/zestsoftware/plone-varnish/issues/165),
[#167](https://github.com/zestsoftware/plone-varnish/issues/167),
[#169](https://github.com/zestsoftware/plone-varnish/issues/169).


## 2.1.2, 2026-12-26

**Summary:** ways around the rules are closed, and more requests of
scanners get "Not found". Two searches that real visitors make no longer
get "Bad Request". The rules are now in several files; your `default.vcl`
stays the same.

Image: `ghcr.io/zestsoftware/plone-varnish:2.1.2`, also `:2.1` and `:2`

### Before you update

- **Does your site have a page `/sslmgr`, directly under the site root?**
  After the update, visitors get "Not found" for it: VPN scanners probe that
  address. To keep it, add this line to your allow list:

  ```
  ^/sslmgr(/|$) -> allow
  ```

  A site with GlobalProtect behind this Varnish allows the software instead:
  `^software:vpn$ -> allow`.

- **Do you have files in your site whose names look like those of a
  server?** After the update these get "Not found": in the root a
  compressed file (`.gz`, `.bz2`, `.xz`, `.zst`, except the sitemaps), a
  shell script (`.sh`), `settings.js` or a source map (`.js.map`), and code
  or configuration below `/config/`; anywhere a `.conf` or `.cnf` file, a
  copy of a server file such as `index.php.txt`, or a rotated log
  (`error.log.1`). Visitors of an ordinary Plone site never ask for these.
  To keep one, add its path to your allow list, as in
  [Allow what is blocked by mistake](https://zestsoftware.github.io/plone-varnish/how-to-guides/false-positives.html).

- **Nothing else to do.** Browsers, Plone and Volto never send the other
  requests that are now refused.

### New

- **More scanners get "Not found":** backup copies and configuration files,
  key files, databases and logs, and the login pages and debug tools of other
  software (Roundcube, WordPress, Elasticsearch, Consul, MinIO, Jenkins,
  Symfony, Laravel, Spring, Rails and more), from a scan that got past 2.1.1.
- **More attacks get "Bad Request":** scripts and shell commands in the
  address of a page, scripts without a tag and SQL injection with tabs or
  comments in a parameter of the address (not in a search text), and system
  files such as `/etc/shadow`.
- **The rules are split into files,** one for each part of the request, in
  `plone/waf/`. Your `default.vcl` still includes only
  `plone/protection.vcl`. If you read or copy the rules yourself, look there.

### Fixed

- **Ways around the rules are closed.** A `..` in the address after an
  allowed path, repeated headers, an unusual `Content-Type`, multipart forms
  that Zope reads differently than Varnish, encoded values on a path with
  `query:` in the allow list, and bodies that made a check fail could each get
  a request past a rule. A `..` in the address now gets "Bad Request", also
  on an allowed path.
- **JSON nested very deep gets "Bad Request" on every page,** not only in
  the REST API. Before, a body of 10 KB posted to any page gave a server
  error in Plone.
- **The limit on logging in** now also counts a login and password sent in
  any JSON body, whatever the method, and no longer lets a login key take a
  request out of the limit for registering or forms.
- **No more "Service Unavailable" from Varnish** for long addresses of the
  REST API, up to the limit of 8192 characters, and for long runs of one
  character in an address.
- **Two false positives:** a browser's check before a search in the REST API
  from another address (a CORS preflight with a query), and a search for text
  such as `sleep(5)` in Volto's search block with `querystringSearchGet`.

Details: [#129](https://github.com/zestsoftware/plone-varnish/issues/129),
[#131](https://github.com/zestsoftware/plone-varnish/issues/131),
[#135](https://github.com/zestsoftware/plone-varnish/issues/135),
[#136](https://github.com/zestsoftware/plone-varnish/issues/136),
[#137](https://github.com/zestsoftware/plone-varnish/issues/137),
[#138](https://github.com/zestsoftware/plone-varnish/issues/138),
[#139](https://github.com/zestsoftware/plone-varnish/issues/139),
[#140](https://github.com/zestsoftware/plone-varnish/issues/140),
[#141](https://github.com/zestsoftware/plone-varnish/issues/141),
[#142](https://github.com/zestsoftware/plone-varnish/issues/142),
[#143](https://github.com/zestsoftware/plone-varnish/issues/143),
[#144](https://github.com/zestsoftware/plone-varnish/issues/144),
[#145](https://github.com/zestsoftware/plone-varnish/issues/145),
[#160](https://github.com/zestsoftware/plone-varnish/issues/160),
[#163](https://github.com/zestsoftware/plone-varnish/issues/163).


## 2.1.1, 2026-12-24

**Summary:** fewer errors from scanners in your logs and error tracker.
Searches that make every current Plone release fail with a server error are
stopped by Varnish. This doesn't make your site safer: these searches give
an error, nothing more.

Image: `ghcr.io/zestsoftware/plone-varnish:2.1.1`, also `:2.1` and `:2`

### Before you update

- **Nothing to do.** Plone and Volto never send these searches, so visitors
  and editors notice no difference.

### New

- **Searches that Plone can't handle get "Bad Request" from Varnish,** until
  Plone itself is fixed. Before, they reached Plone and showed up as a
  server error. This covers sorting on a text field such as the title,
  sort settings that Plone doesn't read, a search term sent more than once,
  and listing queries that Plone can't read. This applies to the search
  page, the REST API and the listings of Volto and Classic UI.
- **Very long addresses get "URI Too Long",** as in Apache and nginx. A
  search text longer than 500 characters gets "Bad Request". Before, a very
  long search text could make Varnish itself fail.
- **`:latest` is the newest release.** It used to be an old build from
  before 1.1.0. It also moves to the next major version, so keep your site
  on `:2` or on a fixed release.

Details: [#121](https://github.com/zestsoftware/plone-varnish/issues/121),
[#123](https://github.com/zestsoftware/plone-varnish/issues/123),
[#125](https://github.com/zestsoftware/plone-varnish/issues/125),
[#127](https://github.com/zestsoftware/plone-varnish/issues/127).


## 2.1.0, 2026-12-23

**Summary:** REST API endpoints that your site or an add-on adds now work
without lines in the allow list (the Basic policy). A site that wants to open
only the endpoints it names chooses the Strict policy. More requests of
scanners and spam bots, and forms that Plone can't read, are stopped before
they give errors in Plone.

Image: `ghcr.io/zestsoftware/plone-varnish:2.1.0`, also `:2.1` and `:2`

A site on `:2.0` stays on 2.0.2, which gets no more rebuilds for security
updates. Change it to `:2` or `:2.1`.

### Before you update

- **Do you rely on Varnish to block endpoints of the REST API that you have
  not allowed?** From this release they go to Plone, also for visitors, and
  Plone's permissions decide. This is about endpoints of your own code, of
  add-ons that plone-varnish doesn't know, and those of Plone that Volto
  doesn't use. To keep blocking them, set the Strict policy in the `vcl_init`
  of your `default.vcl` before you update:

  ```vcl
  var.global_set("plone_waf_policy", "strict");
  ```

  Your allow list works with both policies. With Basic, a line that limits an
  endpoint (`allow:GET`, `allow-token`) still does so. See
  [Open only the endpoints you name](https://zestsoftware.github.io/plone-varnish/how-to-guides/strict-waf.html).

- **Does your site have a page `/metrics`, directly under the site root?**
  After the update, visitors get "Not found" for it. To keep it, add this
  line to your allow list:

  ```
  ^(/\+\+api\+\+)?/metrics/?$ -> allow
  ```

  With the Strict policy this is so for a page `metrics` anywhere in the
  site, such as `/research/metrics`: add a line for its path.

- **Does Prometheus read the metrics of Plone (collective.prometheus) through
  the public address of your site?** That stops working. Let it read them
  directly from Plone, on the internal network.

- **Does a load balancer or a monitor check your site with an `OPTIONS`
  request?** That is the default of `option httpchk` in HAProxy. It now gets
  "Method Not Allowed", and may take the site for down. Let it use `GET` or
  `HEAD`.

- **Do you use the rules on a Varnish of your own, not our image?** They now
  also need the module `rers` (vmod_rers). The official Varnish image has it.

Coming from 1.4, also read "Before you update" of 2.0.0b2 and 2.0.0b1 below,
but leave out their lines for the allow list for add-ons and single sign-on:
with Basic those work without, and for a supported add-on such a line turns
its checks off.

### New

- **Your own endpoints work without a setting,** on Volto and on Classic UI
  sites. The endpoints of Volto and of the
  [supported add-ons](https://zestsoftware.github.io/plone-varnish/reference/protection.html#protection-addons)
  keep their checks, and the protection against attacks, changes from another
  website and too many requests applies to every endpoint. Basic is a little
  more open than 2.0, so that plone-varnish works in any stack as it comes:
  what it doesn't know goes to Plone, whose permissions decide. Strict closes
  that again.
- **The metrics of Prometheus are blocked:** collective.prometheus shows
  everyone how hard the database works, which tells an attacker what to ask
  for to slow your site down. With Basic they can still be read below a page
  (`/news/metrics`), as Varnish can't tell that from a page of that name. If
  your site has this add-on, use Strict, which blocks them there too.
- **The captcha check of eea.kitkat is only open as the endpoint that its form
  uses:** the view that does the same (`captcha-verify`) let anyone make Plone
  call the captcha service.
- **Forms that Plone can't read are refused:** forms that are cut off or
  damaged, as scanners and bots send them. They filled the error log of
  Plone.
- **`PATCH` and `OPTIONS` on a page are refused,** as `PUT` and `DELETE`
  already were. Only scanners send them, and Outlook for a link in a mail.
  The REST API still takes them.
- **More scanners and spam bots are turned away:** the LeakIX scanner, a spam
  bot that fills in contact forms and pretends to be Chrome, scanners that
  send a `Referer` that is not a URL or ask for the page `/*`, and an attack
  on Next.js websites (React2Shell, CVE-2025-55182), which Plone and Volto
  don't use.

### Fixed

- **The limit on logging in** could be avoided by sending a header that the
  rules use themselves.

Details: [#101](https://github.com/zestsoftware/plone-varnish/issues/101),
[#102](https://github.com/zestsoftware/plone-varnish/issues/102),
[#105](https://github.com/zestsoftware/plone-varnish/issues/105),
[#106](https://github.com/zestsoftware/plone-varnish/issues/106),
[#108](https://github.com/zestsoftware/plone-varnish/issues/108),
[#112](https://github.com/zestsoftware/plone-varnish/issues/112),
[#113](https://github.com/zestsoftware/plone-varnish/issues/113),
[#117](https://github.com/zestsoftware/plone-varnish/issues/117),
[#119](https://github.com/zestsoftware/plone-varnish/issues/119), and pull
request [#104](https://github.com/zestsoftware/plone-varnish/pull/104) for the
policies.


## 2.0.2, 2026-12-20

**Summary:** add-ons that call endpoints of their own in the REST API work
without lines in the allow list: the form block, single sign-on in Volto and
Classic UI, and add-ons such as collective.taxonomy, collective.glossary,
collective.bookmarks and those of the EEA. The allow list can limit an
endpoint to its methods, and to editors. On a multilingual Volto site, the
redirect of the home page to a language comes from the cache.

Image: `ghcr.io/zestsoftware/plone-varnish:2.0.2`, also `:2.0` and `:2`

### Before you update

- **Does your allow list have a line for an endpoint that is now open by
  default?** Remove it. Such a line turns off every check on the endpoint,
  also that only editors may call it. This is the case for the lines for
  single sign-on that 2.0.0b2 asked for (`^api:@login-authomatic$`,
  `^api:@login-oidc$`, `^api:@logout-oidc$`), for the form block
  (`^api:@submit-form$`), and for the endpoints of the add-ons in the
  [list of add-ons](https://zestsoftware.github.io/plone-varnish/reference/protection.html#protection-addons).
- **Does your Volto site have the form block?** If you opened
  `@submit-form` in the allow list before, forms had no limit. Now one
  address can send 60 forms an hour, and ask 20 codes by mail an hour
  (`@validate-email-address`, counted with the contact form and password
  resets). If that is too low, set it higher in your `vcl_init`, see below.
- **Does your allow list open an endpoint that only editors use?** Nothing
  changes, but you can now require a token for it, and name its methods:
  `^api:@my-endpoint$ -> allow-token:GET,POST`. See
  [Allow what is blocked by mistake](https://zestsoftware.github.io/plone-varnish/how-to-guides/false-positives.html).

### New

- **The endpoints of add-ons are open by default,** as their Volto add-on or
  their JavaScript calls them, with checks on their methods, their query and
  their body: the form block (volto-form-block with
  collective.volto.formsupport), single sign-on in Volto (volto-authomatic),
  `@inherit` of plone.restapi, collective.taxonomy, collective.glossary,
  RedTurtle's menus, social links and subfooter, collective.bookmarks,
  collective.bbcodesnippets, collective.imageeditor, the add-ons of the EEA,
  and `@hcaptcha` for a contact form with a captcha. Before, they got a 404.
- **Single sign-on in Classic UI works** (pas.plugins.oidc, wcs.samlauth):
  the views on its plugin in `acl_users`, with the method they are called
  with. The rest of `acl_users` stays blocked.
- **The allow list can limit an endpoint** to the methods it needs
  (`allow:POST,PATCH`), and to editors (`allow-token`).
- **Each rate limit can be set** in the `vcl_init` of your `default.vcl`,
  for example more forms for many people behind one address:
  `var.global_set("plone_ratelimit_form", "200/1h");`. See
  [If a rate limit is too low for your site](https://zestsoftware.github.io/plone-varnish/how-to-guides/set-up.html#if-a-rate-limit-is-too-low-for-your-site).
- **Multilingual Volto sites:** the redirect of the home page to a language
  folder comes from the cache, once for each language of the site.
- **More scans of other software get a 404:** Citrix NetScaler, SonicWall,
  the Exchange Control Panel and Druid.

### Fixed

- **Loading more results** with the address of the next page that Plone
  gives (`batching.next`) got an error: Plone writes it in a form that was
  refused.
- **The limits on logging in and on searching** also count a password or a
  search whose name is written with an encoded `:`.
- **A page for when the site is unavailable** that is bigger than 96 KB,
  such as one with its CSS, fonts and images in the page, gave an empty
  error instead.

### Documentation

- The release notes of 1.2.3 and 2.0.0b1 say what a varnishncsa of your own
  has to change, for the Matomo AI Tracker and for the log of the rate
  limit.

Details: [#52](https://github.com/zestsoftware/plone-varnish/issues/52),
[#74](https://github.com/zestsoftware/plone-varnish/issues/74),
[#75](https://github.com/zestsoftware/plone-varnish/issues/75),
[#77](https://github.com/zestsoftware/plone-varnish/issues/77),
[#81](https://github.com/zestsoftware/plone-varnish/issues/81),
[#83](https://github.com/zestsoftware/plone-varnish/issues/83),
[#84](https://github.com/zestsoftware/plone-varnish/issues/84),
[#86](https://github.com/zestsoftware/plone-varnish/issues/86),
[#87](https://github.com/zestsoftware/plone-varnish/issues/87),
[#88](https://github.com/zestsoftware/plone-varnish/issues/88),
[#89](https://github.com/zestsoftware/plone-varnish/issues/89),
[#90](https://github.com/zestsoftware/plone-varnish/issues/90),
[#91](https://github.com/zestsoftware/plone-varnish/issues/91),
[#92](https://github.com/zestsoftware/plone-varnish/issues/92),
[#93](https://github.com/zestsoftware/plone-varnish/issues/93),
[#94](https://github.com/zestsoftware/plone-varnish/issues/94),
[#95](https://github.com/zestsoftware/plone-varnish/issues/95),
[#98](https://github.com/zestsoftware/plone-varnish/issues/98),
[#99](https://github.com/zestsoftware/plone-varnish/issues/99).


## 2.0.1, 2026-12-19

**Summary:** Varnish can keep a Volto site readable while Plone or Volto
restarts, and answer what it can't serve with a page that says so instead of
its own error. Pages are stored compressed, so about four times as many fit
in the cache.

Image: `ghcr.io/zestsoftware/plone-varnish:2.0.1`, also `:2.0` and `:2`

### Before you update

- **Nothing to do.** Without a change to your `default.vcl`, two things are
  different: text (Volto's HTML) is stored compressed, and an expired page
  stays in the cache for a day. Varnish serves it only while the backend is
  down, and it only knows that from a probe: without one, an expired page is
  still served for at most a minute, as before.

### New

- **Pages while Plone or Volto is down:** give Plone and Volto each a backend
  with a probe in your `default.vcl`, and include `plone/unavailable.vcl`.
  Varnish then serves the pages it has for a day, or as long as their
  `stale-if-error` says, while either is down. A visitor who is logged in, or
  asks for a page that is not in the cache, gets a page that the site is
  temporarily unavailable (mount your own, with your language and logo), and
  an editor who saves gets a message in Volto. A day needs `Cache-Control`
  on Volto's pages, which only the experimental `cache-labels` branches
  send; other Volto pages are kept for a minute. See
  [Keep the site up while Plone or Volto is down](https://zestsoftware.github.io/plone-varnish/how-to-guides/backend-down.html);
  `example/volto` is set up this way.

### Documentation

- A section on the versions: 2 is current, 1.4 gets security updates and
  rebuilds while sites move to 2.
- The purging strategy: a page expires after its maximum age, a change
  expires it at once.

Details: [#40](https://github.com/zestsoftware/plone-varnish/issues/40).


## 2.0.0, 2026-12-18

**Summary:** 2.0 is final. The REST API is open only for what Volto uses,
logging in, mail, registering, comments and search have limits of their own,
and the log names the type of each attack. Since 2.0.0b2 only the
documentation changed.

Image: `ghcr.io/zestsoftware/plone-varnish:2.0.0`, also `:2.0` and `:2`

A site on `:1` or `:1.4` does not get this release by itself. Read "Before
you update" of 2.0.0b2 and of 2.0.0b1 below, then change the tag to `:2`.
1.4 keeps getting the security updates of Debian and Varnish for now.

### Documentation

- **The documentation is online** at
  [zestsoftware.github.io/plone-varnish](https://zestsoftware.github.io/plone-varnish/),
  and its examples use `:2`.

Details: [#57](https://github.com/zestsoftware/plone-varnish/issues/57).


## 2.0.0b2, 2026-12-18

**Summary:** the second beta of 2.0. A review before the final release found
ways around the new rules for the REST API and their limits; those are
closed, and calls that the rules refused by mistake pass again.

Image: `ghcr.io/zestsoftware/plone-varnish:2.0.0b2`

Like 2.0.0b1, a beta to try on a test server, published only under this tag.
Coming from 1.4.x, read "Before you update" of 2.0.0b1 below too.

### Before you update

- **Does a script log in with HTTP Basic authentication?** With the right
  password it keeps working. After ten answers "Unauthorized" in a minute
  from one address (a wrong password, or pages the script may not see),
  Basic authentication from that address gets "Too Many Requests" until the
  minute is over. Better: let the script log in once and use a token.
- **Do people use your site from an IPv6 network?** An IPv6 address now
  counts per network (its /64) for every limit, as an office behind one IPv4
  address does.
- **Does your site log in with SSO** (volto-authomatic, with
  pas.plugins.authomatic or pas.plugins.oidc)? The list of login providers
  passes now; allow the endpoints of the plugin:

  ```
  ^api:@login-authomatic$ -> allow
  ^api:@login-oidc$ -> allow
  ^api:@logout-oidc$ -> allow
  ```

- **Does your site use websockets?** Plone and Volto use none, and 2.0 no
  longer lets them through, also not with the setting of 1.4.3: a piped
  connection carries every request after the first past all rules.
- **Does your site use cache labels (`plone/cache-groups.vcl`)?** Give the
  backend in your `default.vcl` a `.probe` that fails when Plone is down:
  without one, Varnish takes Plone for healthy, and serves no expired page
  while it is down.

### Fixed

- **Two ways around the rules for the REST API are closed:** calling a
  service by the name that plone.rest gives it internally, and a name right
  after `++api++` (`/++api++x/`, also fixed in 1.4.2). Both got past every
  rule for the REST API.
- **Changes from another subdomain** with the login of Classic UI are
  refused also when the address has no `++api++`.
- **The limits can't be avoided any more:** not with a `/` after the
  address, and not with a websocket header on an ordinary request. Every way
  Plone checks a password counts as logging in: the login forms of Classic
  UI, a password in the address or a form of any page, a login and password
  sent as JSON, and wrong passwords for HTTP Basic.  The management
  screens of Zope can't be reached any more with the `.x` of an image
  button after `:method`, or with a form field whose name is on a second
  line of its header (these were possible since 1.3). A search through Volto's
  search block (`@querystring-search`) counts as a search; a listing block
  that searches for text counts too, on every page view.
- **A visitor gets at most 1000 items at a time**, also when asked for in
  another form (`b_size:int`, `1e5`) or in the query of a listing or search
  block. A letter written as a code twice (`%2561`) is refused: Plone
  decodes the query of a listing twice, which hid names from the rules.
- **No longer refused:** the list of login providers of SSO, Volto's
  `@blocks-schema`, the choices of a field (`@sources`), copying or moving
  very many items at once, and uploading a file in Classic UI that mentions
  the catalog. A password change no longer counts towards the limit on
  mail.
- **Cache labels:** when Plone fails to give the new version of an expired
  page (an error, or no answer in time), visitors get the expired page
  instead of the error.

Details: [#65](https://github.com/zestsoftware/plone-varnish/issues/65),
[#67](https://github.com/zestsoftware/plone-varnish/issues/67).


## 2.0.0b1, 2026-12-18

**Summary:** a beta of 2.0. The REST API is open only for what Volto uses.
Logging in, mail, registering, comments and search have limits of their own
against password guessing and spam. The log names the type of each attack.

Image: `ghcr.io/zestsoftware/plone-varnish:2.0.0b1`

This is a beta, to try on a test server. It is published only under this
tag, not as `:2` or `:2.0`, so a site on `:1` or `:1.4` does not get it. The
nightly rebuild for security updates of Debian and Varnish covers the latest
final release, not this beta.

### Before you update

- **Does your site have an add-on with REST API endpoints of its own,** such
  as a form block that sends to `@submit-form`? Or does anything upload files
  in parts with TUS (`@tus-upload`)? Varnish now answers "Not Found" for
  every endpoint that Volto doesn't use, and "Method Not Allowed" for a
  method that Volto doesn't use on one of its own endpoints. Add each
  endpoint to your allow list, with `api:` before its name:

  ```
  ^api:@submit-form$ -> allow
  ```

  An allowed endpoint takes every method, also from visitors. Plone's
  permissions still decide what they may do. An add-on that sends more fields
  than Volto does to log in, to comment, with the contact form or to reset a
  password gets "Bad Request". Allow that endpoint in the same way, such as
  `@login`. To find the endpoints, use the add-on on the test server and look
  for `waf:api-` in the log.

- **Does another program use the REST API of your site,** such as a script
  that imports content, an app, or another website that shows your news? It
  now gets an error for what Volto doesn't do:
  - "Not Found" for an endpoint that Volto doesn't use
  - "Method Not Allowed" for a method that Volto doesn't use there
  - "Bad Request" for a query parameter that Volto doesn't send
  - "Unsupported Media Type" for a body that is not JSON
  - "Content Too Large" for a body over 64 KB, except for content, users,
    control panels, types and aliases sent with a token

  Without a token or login cookie it gets "Unauthorized" for what a visitor
  doesn't do, at most 1000 items at a time, and no full objects in a search.
  Allow its endpoints as above.

  A page on another subdomain that changes content through the REST API
  with the Classic UI login gets "Forbidden". Let it send the token in the
  `Authorization` header instead.

- **Do many people use Volto from one address, such as an office network,
  or does a script register users?** The new limits count per address,
  logged in or not: together they may log in 10 times a minute, add or
  register 20 users an hour, send 20 mails an hour with the contact form and
  password resets, and post 60 comments an hour. Visitors may search for text
  30 times a minute. Above that, the next ones get "Too Many Requests".
  Classic UI is not affected.

- **Do you search the Varnish log for blocked requests,** or does a dashboard
  or alert use it? Blocked requests log `waf:<rule>` instead of
  `block_junk:<rule>`. The rate limit logs `waf:ratelimit` instead of
  `ratelimit:<address>`, the new limits `waf:ratelimit-login` and the like,
  and the address is on a `waf-client:` line of its own. These commands find
  all blocked requests (and those that the allow list let through,
  `waf:allowed`), and those of the rate limits:

  ```
  varnishlog -g request -q 'VCL_Log ~ "^waf:"'
  varnishlog -g request -q 'VCL_Log ~ "^waf:" and RespStatus == 429'
  ```

  In a `varnishncsa` format, `%{VCL_Log:block_junk}x` becomes
  `%{VCL_Log:waf}x`. For the rate limit, a query on `VCL_Log:ratelimit`
  becomes `VCL_Log:waf ~ "^ratelimit"`, and `%{VCL_Log:ratelimit}x` (the
  address) becomes `%{VCL_Log:waf-client}x`.

- **Does a varnishncsa write the requests of the rate limit to a log file,**
  such as a second run of the `matomoaitracker-varnishncsa` image with
  `QUERY` and `FORMAT_FILE`? With the query `VCL_Log:ratelimit` it keeps
  running without an error, but writes nothing any more. Change the query
  and the format as above, for example in the environment of the service:

  ```yaml
  QUERY: 'VCL_Log:waf ~ "^ratelimit"'
  ```

  and in the format file `"rule": "%{VCL_Log:waf}x"` and
  `"client_ip": "%{VCL_Log:waf-client}x"`. The log of the Matomo AI Tracker
  itself (`VCL_Log:ai-bot`, `ai-bots.format`) does not change.

- **Volto sites: does the Volto server reach Plone through Varnish?** It
  has to reach Plone directly, with `RAZZLE_INTERNAL_API_PATH`, as in the
  Volto example. Through Varnish it is a visitor without a login, and its
  sitemap (`/sitemap.xml.gz`), which asks for more than 1000 items at once,
  gets "Bad Request".

- **Do you scan your own site with a security scanner,** such as Nessus,
  OpenVAS or Nuclei, through its public address? Tools that name themselves
  in the user agent now get "Forbidden", and the allow list does not change
  that. Scan the backend directly, or give the scanner another user agent.

- **Does your site run Volto 16 or older?** The rules were tested with Volto
  17, 18 and 19. On the test server, look for `waf:api-` in the log while you
  work in Volto.

Your `default.vcl` needs no change: the new rules come with the calls it
already has. Working in Plone with a browser does not change. The rules were
tested in a browser, as an editor and as a visitor, on Plone 6.0.17 with
Volto 17, 6.1.7 with Volto 18 and 6.2.4 with Volto 19, and on each also with
Classic UI.

### Added

- **The REST API is open only for what Volto uses:** Plone's REST API can do
  much more than Volto asks of it, and attackers try the rest, such as
  `@system` or the list of users. Varnish now lets through only the endpoints
  and methods that Volto uses, recorded from Volto 19 in a real browser.
  Visitors who are not logged in get only what a visitor uses: pages,
  navigation, search, listings, comments, the contact form, registering, a
  password reset and logging in. Plone's own permissions still decide what
  someone may do.
- **Each call of the REST API is checked:** Varnish checks the query
  parameters that Volto sends to it, and the size and type of what is sent.
  When someone logs in, comments, uses the contact form or resets a password,
  only the fields that Volto sends are allowed. Calls that gave a server
  error in Plone get "Bad Request". The GoTestWAF test tool found these calls.
- **Limits against password guessing and spam** in the REST API, per
  address, logged in or not:
  - logging in: 10 times a minute
  - the contact form and password resets: 20 an hour
  - registering and adding users: 20 an hour
  - comments: 60 an hour
  - searching for text without logging in: 30 times a minute

  That is far more than one person does in Volto. Classic UI's own forms
  don't count.
- **Changes through the REST API from another subdomain are refused:** in the
  REST API, Plone accepts the login cookie of Classic UI without its usual
  check against forged requests. A page on another subdomain of your domain
  could then make the browser of a logged-in editor change content. Varnish
  now refuses such a change with "Forbidden".
- **Attack tools are turned away:** tools that name themselves in the user
  agent, such as sqlmap, Nikto, Nuclei, WPScan and Nmap, get "Forbidden".
- **Pages can be cached for a day and still expire as soon as they change
  (experimental):** with `plone/cache-groups.vcl`, Plone labels each page
  with what it shows, and a change expires only the pages with those labels.
  It needs an experimental branch of plone.app.caching, and for Volto's pages
  one of Volto too, and an include and four calls in your `default.vcl`. See
  [Expire only the pages a change affects](docs/docs/how-to-guides/cache-labels.md).
  Not for live sites yet.

### Changed

- **The log names the type of attack:** a blocked request logs `waf:<rule>`
  instead of `block_junk:<rule>`. Lines of their own give the type of attack
  in the terms that security tools use (OWASP Core Rule Set, CWE, CAPEC,
  OWASP Automated Threats, CVE), and the client's address. This helps a
  security officer or a log tool. `varnishncsa` can also write a JSON log of
  blocked requests: see
  [See what is blocked](docs/docs/how-to-guides/blocked-requests.md).

### Documentation

- **The documentation has pages of its own:** the details moved from the
  README to [the documentation](docs/docs/index.md). It has a tutorial,
  how-to guides, a reference of every rule, and explanations of purging and
  of the path of a request. The README keeps an overview and a quick start.

This release also has the fixes of 1.4.1: the image installs the security
updates of Debian, and the allow list keeps the management screens blocked.
Coming from 1.4.0, read "Before you update" of 1.4.1 too.

Details: [#41](https://github.com/zestsoftware/plone-varnish/issues/41),
[#48](https://github.com/zestsoftware/plone-varnish/issues/48),
[#53](https://github.com/zestsoftware/plone-varnish/issues/53),
[#57](https://github.com/zestsoftware/plone-varnish/issues/57).


## 1.4.4, 2026-12-18

**Summary:** two more ways to the management screens of Zope and Plone's
tools are closed.

Image: `ghcr.io/zestsoftware/plone-varnish:1.4.4`

### Fixed

- **The management screens stay hidden:** a request could still call them
  through a form when the field had `.x` after its name (as an image button
  sends it), or when its name was on a second line of the field's header.
  Plone itself still asked for a login there.

Details: [#71](https://github.com/zestsoftware/plone-varnish/issues/71).


## 1.4.3, 2026-12-18

**Summary:** two more ways around the rules are closed, and uploads in
Classic UI are no longer refused by mistake.

Image: `ghcr.io/zestsoftware/plone-varnish:1.4.3`

### Before you update

- **Does your site use websockets?** Plone and Volto use none, so Varnish
  no longer lets them through. A site that has them allows them in the
  `vcl_init` of its `default.vcl`, and calls `plone_ratelimit` in `vcl_pipe`
  too:

  ```vcl
  sub vcl_init {
      var.global_set("plone_websocket", "allow");
  }
  sub vcl_pipe {
      call plone_ratelimit;
      call plone_forward_client_ip;
      set bereq.http.Upgrade = req.http.Upgrade;
      set bereq.http.Connection = req.http.Connection;
  }
  ```

### Fixed

- **A letter written as a code twice is refused in listings:** Plone
  decodes the query of a listing twice, so the search trick of the Plone
  security hotfix of 2026-12-15 got past the block when it was written that
  way. A site with the hotfix or Plone 6.2.4 was safe anyway.
- **The limit on requests can't be avoided with a websocket header:** with
  it, any request went straight to Plone, past the limit.
- **Uploads in Classic UI are no longer refused** when the file mentions
  the security filter of the catalog, such as a `catalog.xml`.

Details: [#69](https://github.com/zestsoftware/plone-varnish/issues/69).


## 1.4.2, 2026-12-18

**Summary:** one more way around the rules for the REST API is closed.

Image: `ghcr.io/zestsoftware/plone-varnish:1.4.2`

### Fixed

- **A name after `++api++` is refused:** Plone takes `/++api++x/...` for
  a request to the REST API, as it does `/++api++/...`, but the rules only
  recognised the second. Such a request got past the rules for the API,
  also the block on the search trick of the Plone security hotfix of
  2026-12-15. It now gets "Not Found". Volto and browsers never send it.
  A site with the hotfix or Plone 6.2.4 was safe anyway.

Details: [#65](https://github.com/zestsoftware/plone-varnish/issues/65).


## 1.4.1, 2026-12-18

**Summary:** the image installs the security updates of Debian itself, and
the allow list no longer opens the management screens of Zope and Plone's
tools.

Image: `ghcr.io/zestsoftware/plone-varnish:1.4.1`

### Before you update

- **Does your allow list have a line with `software:` for a page of your own
  site,** such as `^software:jenkins$ -> allow` for a page `/jenkins`? Allow
  that page by its path instead, so that the management screens stay
  blocked below it:

  ```
  ^/jenkins(/|$) -> allow
  ```

  Keep `software:` only for other software that really runs next to Plone,
  behind this Varnish.

### Fixed

- **Debian security updates within a day:** the official varnish image that
  plone-varnish is built on only gets them when its Debian base is renewed,
  about once a month. The one of 14 December still lacked a fix of
  24 November for a library that Varnish loads. The image now installs the
  updates when it is built, and is rebuilt the night after a new update
  comes out. Pin the image with its digest to get each rebuild as a pull
  request from Renovate or Dependabot.
- **The management screens stay hidden:** a path in the allow list, such as
  `^/projects/ -> allow`, also let through the management screens of Zope
  and Plone's internal tools below it (`/projects/manage_main`), which 1.3.1
  hides. A `query:` line did the same for the trick that reaches them
  through the address. And on any page, a slash written as a code (`%2f`)
  got past the block. They stay blocked now. Plone itself still asked for a
  login there.

Details: [#59](https://github.com/zestsoftware/plone-varnish/issues/59),
[#63](https://github.com/zestsoftware/plone-varnish/issues/63).


## 1.4.0, 2026-12-16

**Summary:** the block on the search trick of the Plone security hotfix now
also covers the REST API that Volto uses, and more of a request is checked:
the JSON that Volto sends and the `Referer` header.

Image: `ghcr.io/zestsoftware/plone-varnish:1.4.0`

### Before you update

- **Do editors upload files bigger than about 7.5 MB in Volto?** Volto sends
  a file as text inside its request, which makes it a third bigger, and such
  a request now counts against the same 10 MB limit as a form in Classic UI.
  Bigger uploads get "Content Too Large" after the update. Set the largest
  upload in the `vcl_init` of your `default.vcl`:

  ```vcl
  sub vcl_init {
      var.global_set("plone_body_limit", "100MB");
  }
  ```

- **Does a script or other program write to your site through the REST
  API?** Volto never does the following, but such a request now gets "Bad
  Request": letters or digits written as a code in its JSON (`\u0061` for
  `a`), or JSON nested 100 levels deep. JSON in UTF-16 or UTF-32 gets
  "Unsupported Media Type". Large uploads through TUS are not affected.

- **Volto sites: set `RAZZLE_API_PATH`** to the public address of the site,
  as the Volto example now does. Without it, Volto builds its links from the
  host name in each request.

Install the Plone security hotfix of 2026-12-15 or Plone 6.2.4 anyway:
Varnish makes the hole harder to reach, it does not close it.

### Added

- **The search trick of the hotfix is blocked in the REST API too:** 1.3.6
  and 1.3.7 refused it in addresses and forms, but not in the JSON that
  Volto and other programs send to the REST API, where it worked as well.
  Varnish now reads that JSON and refuses the trick there, also when a
  letter of the name is written as a code. Pages whose text mentions these
  names can still be saved.
- **JSON nested too deep is refused:** it gave a server error in Plone.
- **Attacks in the `Referer` header are refused:** the same SQL injection,
  Log4j and Shellshock patterns as in the User-Agent.
- **A request for several parts of a file at once gets the whole file:**
  Plone answers any number of parts, also overlapping ones, which costs it a
  lot of work for one request. Browsers and video players ask for one part,
  and that still works.
- **The README lists what Varnish and Traefik already refuse themselves,**
  such as request smuggling and invalid headers; a test checks the part of
  Varnish.

Details: [#47](https://github.com/zestsoftware/plone-varnish/issues/47).


## 1.3.7, 2026-12-15

**Summary:** closes a way around the block of 1.3.6 on the search trick that
showed private items: the name could be hidden by writing a letter of it in
code.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.7`

### Before you update

- **Do you have links or tools that write letters or digits as codes in an
  address,** such as `%61` for `a`? Browsers, Plone and Volto never do that,
  but such a request now gets "Bad Request". If it happens on one address,
  put that address in the allow list with `query:` before it, as for the
  other rules on the part after the `?`.

Install the Plone security hotfix of 2026-12-15 or Plone 6.2.4 anyway:
Varnish makes the hole harder to reach, it does not close it.

### Fixed

- **The trick that showed private items in search results is blocked in
  every form:** 1.3.6 refused a search with `allowedRolesAndUsers` in it,
  but not when a letter of that name was written as a code (`%61` or
  `\u0061` for `a`), which Plone reads as the letter. Varnish now refuses
  letters and digits written as a code in the address and in forms.

Details: [#49](https://github.com/zestsoftware/plone-varnish/issues/49).


## 1.3.6, 2026-12-15

**Summary:** closes a way around the block on Plone's tools, which today's
Plone security hotfix showed: the name of the tool can be hidden in a form.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.6`

### Before you update

- **Do editors upload files bigger than 10 MB in Classic UI?** Such uploads
  get "Content Too Large" after the update. Set the largest upload in the
  `vcl_init` of your `default.vcl`, as the examples now do:

  ```vcl
  sub vcl_init {
      var.global_set("plone_body_limit", "100MB");
  }
  ```

  Uploads in Volto are not affected.

- **Do you build Varnish yourself, without Docker?** It now also needs the
  modules `bodyaccess` and `var` from varnish-modules.

Install the Plone security hotfix of 2026-12-15 or the fixed Plone versions
anyway: Varnish makes the holes harder to reach, it does not close them.

### Added

- **Forms can no longer call Plone's tools:** Varnish already refused
  addresses with Plone's tools in them, such as the tool that deletes
  content. But a form can tell Plone which method to call, and so reach the
  tool through the address of any page; today's Plone security hotfix fixed
  three holes that could be reached like that. Varnish now reads forms too,
  and refuses ones that call a method, or that use a trick to hide it.
- **Private items no longer show up in search results through a trick:**
  a search with `allowedRolesAndUsers` in it, which turns off the check on
  who may see an item, is refused.

Details: [#45](https://github.com/zestsoftware/plone-varnish/issues/45).


## 1.3.5, 2026-12-14

**Summary:** closes two old ways into Plone that almost no site uses, WebDAV
and XML-RPC, and blocks the names of more apps that scanners look for.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.5`

### Before you update

- **Does anyone open your site as a network drive, or edit files with an
  external editor?** That uses WebDAV, and stops working after the update. To
  keep it, add this line to your allow list:

  ```
  ^software:webdav$ -> allow
  ```

- **Does another system or a script talk to your site with XML-RPC?** That
  stops working too. To keep it, add:

  ```
  ^software:xmlrpc$ -> allow
  ```

- **Does a script delete content through the REST API?** It keeps working
  if it uses `/++api++` in the address or asks for JSON
  (`Accept: application/json`), as the documentation of the API says. A
  `DELETE` or `PUT` without either of these counts as WebDAV.

- **Does your site have a page called `/gitlab`, `/kibana`, `/sonarqube`,
  `/nagios`, `/zabbix`, `/drupal`, `/joomla`, `/magento`, `/mysql`,
  `/dbadmin` or `/aspnet_client`, directly under the site root?** After the
  update, visitors get "Not found" for it, and for everything below it. To
  keep it, add the name of the software to your allow list, for example:

  ```
  ^software:gitlab$ -> allow
  ```

  The name of the software is the name of the page, except for `/mysql` and
  `/dbadmin` (`phpmyadmin`) and `/aspnet_client` (`iis`). Pages with these
  names deeper in the site, such as `/services/gitlab`, are not affected.

Working in Plone with a browser does not change, in Volto or in Classic UI.

### Added

- **WebDAV and XML-RPC are blocked:** Plone's own screens and its REST API
  don't need them, but Plone can still answer them. Attackers use XML-RPC to
  guess passwords. Varnish now refuses both before they reach Plone.
- **More scanners are turned away:** requests for GitLab, Kibana, SonarQube,
  Nagios, Zabbix, Drupal, Joomla, Magento, phpMyAdmin, IIS and the login pages
  of more VPN products get "Not found" from Varnish, so Plone does not have to
  spend time on them. These rules come from logs that site owners contributed.
- **Attempts to steal cloud passwords are refused:** scanners put the internal
  address where cloud servers keep their credentials (`169.254.169.254`) in
  the path, hoping that your site fetches it for them. They get "Not found".

### Documentation

- **What protects your site, and what doesn't:** the [README](README.md) has a
  table of all rules with the common security terms, useful for a security
  audit, and says what is not covered.
- **After a deploy:** the README explains how to empty the cache, so visitors
  don't get old pages after an update of your site.

Details: [#37](https://github.com/zestsoftware/plone-varnish/issues/37).


## 1.3.4, 2026-12-12

**Summary:** visitors can no longer use up the Sentry quota of your site.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.4`

### Before you update

- **Did you turn on Sentry tracing in the browser yourself?** Sentry then no
  longer connects what it measures in the browser to what it measures in
  Volto and Plone. Error reports are not affected.

### Added

- **Visitors can't force Sentry to measure their requests:** with two special
  headers (`sentry-trace` and `baggage`) anyone could make Sentry record every
  request, whatever limit you set. Varnish now removes those headers. Direct
  requests from your own services keep them.

Details: [#38](https://github.com/zestsoftware/plone-varnish/issues/38).


## 1.3.3, 2026-12-11

**Summary:** blocks the names of five more apps that scanners look for, and
lets you allow more software by name.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.3`

### Before you update

- Does your site have a page called `/solr`, `/geoserver`, `/ipfs`,
  `/autodiscover` or `/developmentserver`, directly under the site root? After
  the update, visitors get "Not found" for it, and for everything below it. To
  keep it, add the name of the software to your allow list, for example:

  ```
  ^software:geoserver$ -> allow
  ```

  The names are `solr`, `geoserver`, `ipfs`, `exchange` (for `/autodiscover`)
  and `sap` (for `/developmentserver`). Pages with these names deeper in the
  site are not affected.

### Added

- **More software can be allowed by name:** does your site run other software
  next to Plone, such as Solr, GeoServer or Magento? One line in the allow
  list now lets its requests through, and the log shows which software a
  blocked request was for.

Details: [#33](https://github.com/zestsoftware/plone-varnish/issues/33).


## 1.3.2, 2026-12-11

**Summary:** blocks more scanners and attacks before they reach Plone, and
stops blocking a few ordinary page names by mistake.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.2`

### Before you update

- Does your site have a page called `/jenkins`, `/grafana`, `/nacos`,
  `/umbraco` or `/sitecore`, directly under the site root? After the update,
  visitors get "Not found" for it, and for everything below it. To keep it,
  add the name to your allow list, for example:

  ```
  ^software:jenkins$ -> allow
  ```

  These are the names of other software that scanners look for. Pages with
  these names deeper in the site, such as `/team/jenkins`, are not affected.

### Added

- **More scanners are turned away:** requests for other software that is not
  part of a Plone site (Jenkins, Grafana, SharePoint, phpMyAdmin, Adminer,
  GraphiQL, Go's debug pages) get "Not found" from Varnish, so Plone does not
  have to spend time on them.
- **More attacks are refused:** attempts to run commands on the server, to
  inject text into the response headers, and attacks hidden in the browser
  name (the user agent) get "Bad request" without reaching Plone.
- **The Censys scanner is refused.** It is not a search engine and brings no
  visitors.

### Fixed

- **Ordinary pages that were blocked by mistake work again:** pages like
  `/telescopes-for-beginners`, `/server-information`, `/sdk` and
  `/blog/xmlrpc-explained` were refused because their names start like those
  of other software.

Details: [#24](https://github.com/zestsoftware/plone-varnish/issues/24),
[#28](https://github.com/zestsoftware/plone-varnish/issues/28),
[#32](https://github.com/zestsoftware/plone-varnish/issues/32).


## 1.3.1, 2026-12-09

**Summary:** the management screens of Zope and Plone's internal tools can
no longer be reached from the internet.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.1`

### Before you update

- **Do you use the ZMI (`/manage_main`) through the public address of the
  site?** After the update you get "Not found" there. Use it through the
  backend itself instead, for example with an SSH tunnel to the Zope port.
- **Volto sites: do you use `/ClassicUI`?** It is blocked from now on. To
  keep it, add this line to the `vcl_init` of your `default.vcl`:

  ```
  var.global_set("plone_classic_ui", "allow");
  ```

  The Volto example has this line, set to `"block"`.

### Changed

- **The ZMI and Plone's internal tools are hidden:** `manage_main`,
  `portal_setup`, `acl_users`, `MailHost` and the like get "Not found",
  also when they are reached below a page or in a disguised way. Security
  fixes for Plone keep closing holes in these tools; now they are out of
  reach from the internet. What editors of a Classic UI site need from them
  keeps working: the login redirect, the Actions and Configuration Registry
  control panels, and the error details in the Errors control panel.

Details: [#25](https://github.com/zestsoftware/plone-varnish/issues/25).


## 1.3.0, 2026-12-08

**Summary:** an allow list for pages that are blocked by mistake, more
attacks refused, and the image keeps getting the security updates of
Varnish.

Image: `ghcr.io/zestsoftware/plone-varnish:1.3.0`

### Before you update

- A link whose query string really contains text like `sleep(8)` or
  `{{7*7}}` in a parameter is refused from now on. A search for such text
  still works. If a page of your site needs it, add the page to the allow
  list with `query:` before it, for example `^query:/formulas$ -> allow`.

### Added

- **An allow list for false alarms:** if plone-varnish blocks a real page of
  your site, such as an uploaded `backup.zip`, add it to the allow list. You
  put the file in a directory that you mount in the container; Varnish reads
  it again every 10 seconds, without a restart. A site that runs other
  software next to Plone, such as WordPress, allows that software by name.
- **Attacks in the query string are refused:** SQL injection, scripts and
  similar tricks in the part of a link after the `?` get "Bad request".
  Visitors can still search for these words.
- **Every blocked request says why:** the Varnish log names the rule that
  blocked it, so you can see what was blocked and spot a false alarm.
- **Security updates of Varnish arrive without a new release:** when the
  Varnish base image is updated, the image of the latest release is rebuilt
  under the same tags. Pin the image by digest if you want Renovate or
  Dependabot to propose these updates.

Details: [#13](https://github.com/zestsoftware/plone-varnish/issues/13),
[#21](https://github.com/zestsoftware/plone-varnish/issues/21).


## 1.2.3, 2026-12-04

**Summary:** for sites that track AI bots in Matomo: AI agents that browse
with a real browser are recognised too.

Image: `ghcr.io/zestsoftware/plone-varnish:1.2.3`

### Before you update

- Only for sites with the Matomo AI Tracker: update the add-on, its shipper
  and its varnishncsa image to 1.1.0 together with this release.
- **Does your site keep its own `ai-bots.format`,** in a varnishncsa image
  of its own or a varnishncsa service without Docker? Without the new
  format, AI agents that sign their requests, such as ChatGPT's agent, are
  not counted: the Varnish log knows them, but the add-on only recognises
  them by their `Signature-Agent`, which the old format leaves out. Nothing
  reports an error. Copy `varnishncsa/ai-bots.format` of
  collective.matomoaitracker 1.1.0: it adds `signature`, `signature_input`
  and `signature_agent`.

### Changed

- **AI agents in a real browser are counted:** they are logged as agents in
  Matomo instead of as ordinary visitors.

Details: [#18](https://github.com/zestsoftware/plone-varnish/issues/18).


## 1.2.2, 2026-12-03

**Summary:** more scanners turned away, and fewer requests that make Plone
crash.

Image: `ghcr.io/zestsoftware/plone-varnish:1.2.2`

### Added

- **More scanners are turned away:** a scraper that sends a cut-off browser
  name, and scanners that look for configuration files, passwords and the
  login pages of other software.
- **Links that made Plone show an error page are refused:** some crawlers
  build links with broken paging or sorting values, which made Plone fail.
  They now get "Bad request" from Varnish.

The same changes are in 1.1.4, for sites that stay on 1.1.

Details: [#16](https://github.com/zestsoftware/plone-varnish/issues/16).


## 1.2.1, 2026-12-03

**Summary:** for sites that collect the Content-Security-Policy reports of
browsers.

Image: `ghcr.io/zestsoftware/plone-varnish:1.2.1`

### Added

- **CSP reports are passed on, with a limit:** each browser can send at most
  20 reports a minute, so a broken page cannot flood your site with them.
  Include `csp-reporting.vcl` in your `default.vcl` to use it.

Details: [#14](https://github.com/zestsoftware/plone-varnish/issues/14).


## 1.2.0, 2026-12-03

**Summary:** for sites that track AI bots in Matomo: the Varnish part is in
the image.

Image: `ghcr.io/zestsoftware/plone-varnish:1.2.0`

### Added

- **Matomo AI Tracker built in:** include `matomoaitracker.vcl` in your
  `default.vcl` instead of keeping a copy of it in each site.

Details: [#11](https://github.com/zestsoftware/plone-varnish/issues/11).


## 1.1.4, 2026-12-03

**Summary:** the changes of 1.2.2, for sites that stay on 1.1.

Image: `ghcr.io/zestsoftware/plone-varnish:1.1.4`

Details: [#16](https://github.com/zestsoftware/plone-varnish/issues/16).


## 1.1.3, 2026-11-30

**Summary:** sitemaps no longer put a heavy load on Plone.

Image: `ghcr.io/zestsoftware/plone-varnish:1.1.3`

### Fixed

- **Sitemaps are cached for an hour:** every request for the sitemap made
  Plone list the whole site again. Search engines ask for it often.

Details: [#9](https://github.com/zestsoftware/plone-varnish/issues/9).


## 1.1.2, 2026-11-29

**Summary:** a site no longer stays "not found" for minutes after a deploy
or a restart.

Image: `ghcr.io/zestsoftware/plone-varnish:1.1.2`

### Fixed

- **No more lingering "not found" after a restart:** while the site was
  starting, the proxy in front of it answered "not found", and Varnish kept
  that answer for 5 minutes. It no longer keeps it.

Details: [#7](https://github.com/zestsoftware/plone-varnish/issues/7).


## 1.1.1, 2026-11-29

**Summary:** faster pages for multilingual Volto sites.

Image: `ghcr.io/zestsoftware/plone-varnish:1.1.1`

### Fixed

- **Pages in a language folder are cached:** the language cookie made every
  page of a multilingual Volto site go to Plone for anonymous visitors. The
  address already says which language a page is in, so the cookie is
  ignored there.

Details: [#3](https://github.com/zestsoftware/plone-varnish/issues/3).


## 1.1.0, 2026-11-26

**Summary:** plone-varnish is now for any Plone project, with the caching
every Plone site needs built in.

Image: `ghcr.io/zestsoftware/plone-varnish:1.1.0`

### Before you update

- **Rename in your `default.vcl`:** the includes moved from `zest/` to
  `plone/`, and every `zest_` name is now `plone_` (for example
  `zest_block_junk` becomes `plone_block_junk`).
- **Use a version tag:** the image tags `main` and `latest` are gone. Use a
  release, such as `:1.1.0` or `:1`.

### Added

- **Caching for Classic UI and Volto:** the caching rules that every Plone
  site needs, so your own `default.vcl` stays short.
- **Examples:** a ready `default.vcl` for a Volto site and for a Classic UI
  site.

### Changed

- **MIT license** instead of GPL, like the Plone project templates.

## 1.0.0, 2026-11-26

**Summary:** the first version: the real address of each visitor, blocking
of scanners and junk requests, and a limit on the number of requests per
visitor.

Image: `ghcr.io/zestsoftware/plone-varnish:1.0.0`
