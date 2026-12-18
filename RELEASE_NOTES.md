# Release notes

What each release of plone-varnish means for your site, in plain terms: what
is new, what is fixed, and what you may have to do. The full technical list
is in [CHANGES.md](CHANGES.md).

Each release is published as the image
`ghcr.io/zestsoftware/plone-varnish:<version>`, and also as `:<major>.<minor>`
and `:<major>`. If your site uses `:1` or `:1.3`, it gets a new release the
next time it pulls the image, so read "Before you update" of each release
since the one you run.

A pre-release, such as `2.0.0b1`, is only published under its own version,
to try on a test server: `:2` and `:2.0` follow with the final release.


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
