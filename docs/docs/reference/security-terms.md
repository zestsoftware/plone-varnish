---
myst:
  html_meta:
    "description": "Each rule of plone-varnish in the terms of OWASP CRS, CWE, CAPEC and OWASP Automated Threats."
    "property=og:description": "Each rule of plone-varnish in the terms of OWASP CRS, CWE, CAPEC and OWASP Automated Threats."
    "property=og:title": "Security terms"
    "keywords": "Plone, Varnish, plone-varnish, Security terms"
---

# Security terms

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
blocked requests as JSON, see {doc}`/how-to-guides/blocked-requests`.

| `waf` | Protection | `waf-attack` | `waf-cwe` | `waf-capec`, `waf-oat`, `waf-cve` |
|---|---|---|---|---|
| `user-agent` | Bot mitigation: a truncated user agent of a scraper | `attack-reputation-scanner` | | OAT-011 Scraping |
| `user-agent` | Scanner detection: truncated user agent of a scanner, Chrome without `(KHTML, like Gecko)`, Censys, attack tools (sqlmap, Nikto, Nuclei, ...) | `attack-reputation-scanner` | | CAPEC-310, OAT-014 Vulnerability Scanning |
| `ua-attack` | SQL injection (SQLi) in the `User-Agent` | `attack-sqli` | CWE-89 | CAPEC-66 |
| `ua-attack` | Log4Shell (RCE) in the `User-Agent` | `attack-rce` | CWE-917 | CVE-2021-44228 |
| `ua-attack` | Shellshock (RCE) in the `User-Agent` | `attack-rce` | CWE-78 | CVE-2014-6271 |
| `referer` | Scanner detection: a `Referer` that is only a host name | `attack-reputation-scanner` | | CAPEC-310, OAT-014 Vulnerability Scanning |
| `referer-attack` | SQL injection (SQLi) in the `Referer` | `attack-sqli` | CWE-89 | CAPEC-66 |
| `referer-attack` | Log4Shell (RCE) in the `Referer` | `attack-rce` | CWE-917 | CVE-2021-44228 |
| `referer-attack` | Shellshock (RCE) in the `Referer` | `attack-rce` | CWE-78 | CVE-2014-6271 |
| `header-attack` | React2Shell (RCE): a `Next-Action` header, which only Next.js uses | `attack-rce` | CWE-502 | CVE-2025-55182 |
| `method` | Method enforcement: CONNECT, open proxy probes | `attack-generic` | CWE-441 | |
| `method` | Method enforcement: TRACE and TRACK, Cross-Site Tracing (XST) | `attack-generic` | | CAPEC-107 |
| `webdav` | Method enforcement (allowlist of methods): WebDAV | `attack-generic` | CWE-749 | |
| `api-namespace` | Interpretation conflict: a name after `++api++`, which plone.rest ignores | `attack-protocol` | CWE-436 | |
| `xmlrpc` | Attack surface reduction: XML-RPC | `attack-protocol` | CWE-749 | OAT-007 Credential Cracking |
| `utf-8` | Protocol enforcement: UTF-8 encoding abuse | `attack-protocol` | CWE-176 | |
| `dot-segment` | Path traversal: a `.` or `..` segment in the path, also encoded | `attack-lfi` | CWE-22 | CAPEC-126 |
| `encoded` | Protocol enforcement: URL encoding abuse | `attack-protocol` | CWE-177 | |
| `characters` | Path traversal in the path, also double encoded | `attack-lfi` | CWE-22 | CAPEC-126 |
| `characters` | SQL injection in the path | `attack-sqli` | CWE-89 | CAPEC-66 |
| `characters` | Cross-site scripting (XSS) in the path: an event handler that calls something, `alert(document.domain)` | `attack-xss` | CWE-79 | CAPEC-63 |
| `characters` | OS command injection in the path: a command after `;` or `$(` | `attack-rce` | CWE-78 | CAPEC-88 |
| `characters` | HTTP header injection: CR or LF in the path | `attack-protocol` | CWE-113 | |
| `characters` | Null byte and other control characters in the path | `attack-protocol` | CWE-158 | |
| `characters` | Other invalid characters in the path | `attack-protocol` | CWE-20 | |
| `not-a-url` | Malformed requests of crawlers, and a `*` as a path segment, not an attack | | | |
| `scan` | Forced browsing: backup files | `attack-lfi` | CWE-530 | CAPEC-87, OAT-014 |
| `scan`, `scan-root` | Forced browsing, restricted file access | `attack-lfi` | CWE-552 | CAPEC-87, OAT-014 |
| `scan` | Server-side request forgery: the cloud metadata address | `attack-ssrf` | CWE-918 | CAPEC-664 |
| `software:<name>` | Forced browsing for other software | | CWE-425 | CAPEC-87, OAT-014 |
| `addon:<name>` | Forced browsing: a view of a Plone add-on that nobody needs from outside | | CWE-425 | CAPEC-87, OAT-014 |
| `system` | Admin interface restriction: the ZMI, Plone's tools | | CWE-749 | CAPEC-1 |
| `query-system` | The same and the views of `addon:<name>`, through a parameter | | CWE-749 | CAPEC-1 |
| `query-system` | The same, hidden with URL encoding | `attack-protocol` | CWE-177 | |
| `body-system` | The same and the views of `addon:<name>`, through a field of a form in the body | | CWE-749 | CAPEC-1 |
| `body-system` | The same, hidden with URL encoding | `attack-protocol` | CWE-177 | |
| `query-catalog`, `body-catalog` | Authorization bypass: the security filter of the catalog in a query, also in the JSON of the REST API | | CWE-639 | |
| `query-encoded`, `body-encoded` | Protocol enforcement: URL encoding abuse in a value, and JSON escapes in the query string and in JSON | `attack-protocol` | CWE-177 | |
| `body-charset` | Protocol enforcement: the charset of a form or of a part of a multipart form, JSON in UTF-16 or UTF-32 (any JSON body) | `attack-protocol` | CWE-172 | |
| `body-type` | Protocol enforcement: a `Content-Type` with a byte above `7F` | `attack-protocol` | CWE-172 | |
| `body-size` | A form or JSON body too big to read | `attack-protocol` | CWE-770 | |
| `body-multipart` | Protocol enforcement: a multipart form without one boundary that the rules can read, or without a body, or with other text right around a boundary | `attack-protocol` | CWE-20 | |
| `body-multipart-header` | Protocol enforcement: the headers of a part of a multipart form | `attack-protocol` | CWE-20 | |
| `body-multipart-end` | Protocol enforcement: a multipart form that is cut off | `attack-protocol` | CWE-20 | |
| `body-depth` | Uncontrolled recursion: JSON nested 100 levels or deeper (any JSON body) | | CWE-674 | CAPEC-230 |
| `classic-ui` | Attack surface reduction: `/ClassicUI` on a Volto site | | CWE-749 | |
| `query-attack` | SQL injection (SQLi) | `attack-sqli` | CWE-89 | CAPEC-66 |
| `query-attack` | Cross-site scripting (XSS) | `attack-xss` | CWE-79 | CAPEC-63 |
| `query-attack` | Log4Shell (RCE) | `attack-rce` | CWE-917 | CVE-2021-44228 |
| `query-attack` | Null byte and other control characters | `attack-protocol` | CWE-158 | |
| `query-attack` | Server-side template injection (SSTI) | `attack-ssti` | CWE-1336 | |
| `query-attack` | PHP-CGI argument injection (RCE) | `attack-injection-php` | CWE-78 | CVE-2024-4577 |
| `query-attack` | OS command injection (RCE) | `attack-rce` | CWE-78 | CAPEC-88 |
| `query-files` | Path traversal, local file inclusion (LFI) | `attack-lfi` | CWE-22 | CAPEC-126 |
| `query-ssrf` | Server-side request forgery: the cloud metadata address, `gopher://` and `dict://` | `attack-ssrf` | CWE-918 | CAPEC-664 |
| `b_start` | Input validation: not an integer | | CWE-20 | |
| `b_start` | HTTP Parameter Pollution (HPP) | `attack-protocol` | CWE-235 | CAPEC-460 |
| `sort_on` | Input validation (allowlist of characters) | | CWE-20 | |
| `url-length` | Resource exhaustion: a URL longer than 8192 characters | `attack-protocol` | CWE-770 | |
| `search-length` | Input validation: search text longer than 500 characters | | CWE-20 | |
| `sort_on-text` | Input validation, virtual patch: `sort_on` on a text index, also in the JSON of `@querystring-search` | | CWE-20 | |
| `sort-param` | Input validation, virtual patch: `sort-on`, `sort-order`, `sort-limit`, `sort_order` or `sort_limit` with a converter, a criterion on a sort parameter | | CWE-20 | |
| `operator` | Input validation, virtual patch: the operator of an index other than `and` or `or` | | CWE-20 | |
| `SearchableText` | HTTP Parameter Pollution (HPP), virtual patch: `SearchableText` more than once, or as a list or record | `attack-protocol` | CWE-235 | CAPEC-460 |
| `querystring-query` | Input validation, virtual patch: a query of `@querystring-search` that is no list of criteria | | CWE-20 | |
| `querystring-value` | Input validation, virtual patch: a criterion value of `@querystring-search` that its operation can't use | | CWE-20 | |
| `api-endpoint` | Forced browsing: an endpoint of the REST API that neither Volto nor a supported add-on uses (only with the policy `strict`) | | CWE-425 | CAPEC-87, OAT-014 |
| `api-method` | Method enforcement (allowlist of methods per endpoint of the REST API) | `attack-generic` | CWE-749 | |
| `api-query` | Input validation: the query parameters of a call of the REST API | | CWE-20 | |
| `api-batch` | Resource exhaustion: more than 1000 items (also in the body of `@querystring-search`), or full objects in a search, for a visitor | | CWE-770 | OAT-015 Denial of Service |
| `api-service` | Interpretation conflict: a service of plone.rest called by its view name | `attack-protocol` | CWE-436 | |
| `api-content-type` | Protocol enforcement (restricted content types): a body of the REST API that is not JSON | `attack-protocol` | CWE-436 | |
| `api-body-size` | A body of the REST API bigger than that call needs | `attack-protocol` | CWE-770 | |
| `api-body-json` | A body of the REST API that is no JSON object or array, or a PATCH or PUT without one | | CWE-20 | |
| `api-body-keys` | Mass assignment: other keys in what a visitor sends (also at the top of a form of the form block) | | CWE-915 | |
| `api-csrf` | Cross-site request forgery: a change through the REST API (also JSON in `Accept` without `++api++`) with the login cookie of Classic UI, from another site or subdomain | | CWE-352 | CAPEC-62 |
| `api-anonymous` | Attack surface reduction: the REST API without a token or login cookie, except what a visitor uses (also an endpoint in the allow list with `allow-token`) | | CWE-306 | OAT-014 Vulnerability Scanning |
| `ratelimit` | Rate limiting per client IP address | | CWE-770 | OAT-015 Denial of Service |
| `ratelimit-login` | Rate limiting of logging in: the REST API, the login forms, a login and password in any JSON body or `__ac_password` on any page, failed HTTP Basic authentication | | CWE-307 | OAT-008 Credential Stuffing |
| `login-off` | Attack surface reduction: logins closed with `plone_allow_login_from` (forms, endpoints, HTTP authentication, a password in the query string or the body) | | | OAT-008 Credential Stuffing |
| `ratelimit-mail` | Rate limiting of the contact form, password resets (not a password change) and the codes by mail of the form block | | CWE-799 | OAT-017 Spamming |
| `ratelimit-form` | Rate limiting of the forms of the form block | | CWE-799 | OAT-017 Spamming |
| `ratelimit-users` | Rate limiting of registering | | CWE-799 | OAT-019 Account Creation |
| `ratelimit-comments` | Rate limiting of comments | | CWE-799 | OAT-017 Spamming |
| `ratelimit-search` | Rate limiting of full-text search by visitors, in `@search` and `@querystring-search` | | CWE-770 | OAT-015 Denial of Service |
| `allowed` | Not blocked: a rule was skipped by the allow list | | | |

## Not logged

Without a log line of their own: IP spoofing protection (a forged
`X-Forwarded-For`, CWE-348), access control for PURGE and BAN (IP allowlist),
and no authenticated content in the shared cache (CWE-524).

## Covered by Varnish and Traefik

Covered by Varnish and Traefik themselves (`tests/protocol.vtc` checks the
part of Varnish):

- **Request smuggling** (CWE-444): `Content-Length` together with
  `Transfer-Encoding`, two different `Content-Length` headers, and any
  `Transfer-Encoding` other than `chunked` get a 400 from Varnish.
- **Invalid headers** (CWE-113): a CR, a control character or DEL in a
  header, a space in a header name, two `Host` headers: a 400.
- **Header size**: a header over 8 KB (`http_req_hdr_len`), more than 32 KB
  of headers (`http_req_size`) or more than 64 headers (`http_max_hdr`): a
  400.  The request line counts only for `http_req_size`; a URL longer than
  8192 characters gets a 414 from the rules (`url-length`).
- **Host** (CWE-644): Traefik routes only the host names of the site, and
  Varnish caches per host.  Plone gets its host from the VirtualHostMonster
  rewrite, not from the request.  Volto builds its links from the `Host`
  header unless `RAZZLE_API_PATH` is set: set it, as the examples do.
- **Headers that override the URL or method** (`X-Original-URL`,
  `X-Rewrite-URL`, `X-HTTP-Method-Override`): neither Zope, plone.restapi
  nor Volto reads them.  `X-Forwarded-Host`, `X-Forwarded-Proto` and the
  like are replaced by Traefik on the public entrypoint, which trusts no
  one (no `trustedIPs`).

## Not covered

- **Attacks in JSON values and other headers.**  The rules look for
  Plone's own weak spots in JSON, not for SQL injection or cross-site
  scripting in general: the blocks of Volto hold rich text, which would
  give false positives.  Plone's catalog is no SQL database.  Of the
  headers, the `User-Agent` and `Referer` are checked for attacks, and
  `Next-Action` is refused.
- **DDoS.**  The rate limit stops small application layer (L7) floods from a
  few addresses, not a distributed or volumetric (L3/L4) attack.
- **Vulnerabilities themselves.**  A rule makes a hole harder to reach; keep
  installing the security updates of Plone.
