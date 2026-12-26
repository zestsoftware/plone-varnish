# Application-specific WAF rules (virtual patching) and rate limiting for
# Plone: requests answered without the backend.
#
# The comments name each rule with the terms of the OWASP Core Rule Set (CRS),
# the CWE or CAPEC of the weakness or attack, and the OWASP Automated Threats
# (OAT).  The terms classify the rules; the rules themselves are not those of
# the CRS.  They see the URL, the method, the User-Agent and the Referer, and
# in the request body a form, and the JSON of an API request
# (plone_block_junk_body).  docs/docs/reference/security-terms.md has a
# table of all rules.
#
#     include "plone/client.vcl";
#     include "plone/protection.vcl";
#
# req.url must be the public path of the site: the VirtualHostMonster
# rewrite happens behind Varnish.  Call plone_block_junk in vcl_recv after
# plone_detect_client_ip, and plone_ratelimit in vcl_miss and vcl_pass.
#
# Each blocked request logs the rule that blocked it, and the type of attack
# in standard terms (see plone_waf_log):
#   varnishlog -g request -q 'VCL_Log ~ "^waf:"'
vcl 4.1;

import bodyaccess;
import cfg;
import rers;
import std;
import var;
import vsthrottle;

sub vcl_init {
    # Paths that skip the path rules of plone_block_junk, for false
    # positives.  One regular expression per line, matched against the path
    # without the query string:
    #
    #     (?i)^/downloads/backup\.zip$ -> allow
    #
    # Only exactly "allow" allows a path, software:, addon: or query: line;
    # methods (allow:GET) and allow-token are for api: lines
    # (plone_block_api).
    #
    # No comments: a line that is not "<regexp> -> <value>" makes vmod_cfg
    # ignore the whole file and keep the rules it had (a VCL_Error in
    # varnishlog).  Changes are picked up within 10 seconds, without a reload.
    # The image has an empty file; a site mounts a directory over
    # /etc/varnish/allow/ (not the file itself: editors replace a file, and a
    # bind mount of a file keeps showing the old one).
    new plone_allow = cfg.rules("file:///etc/varnish/allow/plone.rules", period=10);

    # For plone_block_junk_multipart, whose regular expressions have the
    # boundary of the request in them: bodyaccess only takes those that are
    # known when the VCL is compiled.  It keeps one: every form has a boundary
    # of its own.
    new plone_multipart = rers.init(1);
}

# Logs the rule in req.http.x-plone-waf, and removes it.  x-plone-waf has
# the rule, then the type of attack in standard terms: "query-attack
# attack-sqli CWE-89 CAPEC-66".  Each gets a log line of its own:
#
#     waf:query-attack          the rule of plone-varnish, as in the allow list
#     waf-attack:attack-sqli    the attack tag of the OWASP Core Rule Set (CRS)
#                               for that kind of rule
#     waf-cwe:CWE-89            the weakness (CWE)
#     waf-capec:CAPEC-66        the attack pattern (CAPEC)
#     waf-oat:OAT-014           the OWASP Automated Threat
#     waf-cve:CVE-2021-44228    the vulnerability, for rules against one exploit
#     waf-client:192.0.2.10     the client address of plone_detect_client_ip
#
# A term that doesn't apply is not logged.  varnishncsa writes each with
# %{VCL_Log:waf-cwe}x and the like: one line per field, so that a JSON log
# of varnishncsa -j can have a field for each (see
# docs/docs/how-to-guides/blocked-requests.md).
sub plone_waf_log {
    std.log("waf:" + regsub(req.http.x-plone-waf, " .*$", ""));
    if (req.http.x-plone-waf ~ " attack-") {
        std.log("waf-attack:" + regsub(req.http.x-plone-waf, "^.* (attack-[a-z-]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " CWE-") {
        std.log("waf-cwe:" + regsub(req.http.x-plone-waf, "^.* (CWE-[0-9]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " CAPEC-") {
        std.log("waf-capec:" + regsub(req.http.x-plone-waf, "^.* (CAPEC-[0-9]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " OAT-") {
        std.log("waf-oat:" + regsub(req.http.x-plone-waf, "^.* (OAT-[0-9]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " CVE-") {
        std.log("waf-cve:" + regsub(req.http.x-plone-waf, "^.* (CVE-[0-9]+-[0-9]+).*$", "\1"));
    }
    if (req.http.x-client-ip) {
        std.log("waf-client:" + req.http.x-client-ip);
    }
    unset req.http.x-plone-waf;
}

# Request filtering: the entry point of all rules except the rate limit.
sub plone_block_junk {
    # PURGE and BAN never reach the backend: plone_purge_allowed decides.  A
    # BAN has a regular expression as its URL.
    if (req.method == "PURGE" || req.method == "BAN") {
        return;
    }
    # Set by the rules only: for plone_waf_log, for plone_ratelimit
    # (x-plone-fts, x-plone-login, x-plone-nomail), and by plone_groups_hit before a restart
    # (x-plone-fresh, cache-groups.vcl), and by plone_volto_recv
    # (x-plone-language, volto.vcl).
    unset req.http.x-plone-language;
    unset req.http.x-plone-waf;
    unset req.http.x-plone-fts;
    unset req.http.x-plone-login;
    # No websockets: Plone and Volto use none, and a piped connection would
    # carry any request past every rule after the first.
    unset req.http.Upgrade;
    unset req.http.x-plone-nomail;
    unset req.http.x-plone-text;
    # Set by plone_block_api_body, which not every request reaches: "login"
    # from a client would keep its password out of ratelimit-login.
    unset req.http.x-plone-api-keys;
    if (req.restarts == 0) {
        unset req.http.x-plone-fresh;
    }
    # The WSGI server (waitress) joins a repeated header with ", ", and Zope
    # reads them so: the rules below too, before the first that reads them.
    std.collect(req.http.Content-Type);
    std.collect(req.http.Range);
    std.collect(req.http.Accept);

    # Resource exhaustion (CWE-770): a URL longer than 8 kB (8192
    # characters), the limit of a request line in Apache and nginx.  Varnish
    # takes up to 32 kB (http_req_size), but the rules below copy the query
    # string several times, which for a longer one doesn't fit in
    # workspace_client (96k by default: a 500), and some regular expressions
    # take more than pcre2_match_limit for it (a 503).  First, before any
    # copy.  Up to 8192 the copies fit with the headers of a browser
    # (tests/long_urls_flow.vtc): count each new copy of the query string.
    if (req.url ~ "^[\s\S]{8193}") {
        set req.http.x-plone-waf = "url-length attack-protocol CWE-770";
        call plone_waf_log;
        return (synth(414, "URI Too Long"));
    }
    # Input validation (CWE-20): search text longer than 500 characters: a
    # pasted document or junk, not a title or a sentence that a visitor
    # looks for.  Characters, not bytes: a UTF-8 character counts as one,
    # also URL encoded.  In the query string of any URL, and in a criterion
    # SearchableText of @querystring-search: the query of GET here, the
    # body in plone_block_junk_json.  A character is the group c, called
    # 501 times: written out 501 times it is too large for PCRE2, and the
    # atomic group around each call keeps the JIT stack small.  Plone uses
    # the last criterion SearchableText, and GET counts only that one: one
    # count for each criterion goes over pcre2_match_limit in 8 kB.
    if (req.url ~ "[?&]SearchableText(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?>(?&c)){501}(?(DEFINE)(?<c>(?>%[c-fC-F][0-9a-fA-F](?:%[89abAB][0-9a-fA-F])*+|[\xc0-\xff][\x80-\xbf]*+|%[0-9a-fA-F]{2}|[^&])))" ||
        (req.url ~ "(?:%40|@)querystring-search(?:/|%2[fF])*(?:\?|$)" &&
         (req.url ~ "[?&]query=(?>[^&]*(?:%22|\x22)i(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)SearchableText(?:%22|\x22))(?>(?:[^%&}]|%(?!7[dD])[0-9a-fA-F]{2})*?(?:%22|\x22)v(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22))(?>(?&c)){501}(?(DEFINE)(?<c>(?>%[c-fC-F][0-9a-fA-F](?:%[89abAB][0-9a-fA-F])*+|[\xc0-\xff][\x80-\xbf]*+|(?:%5[cC]|\\)(?:u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}|[^%&])|%(?!22|5[cC])[0-9a-fA-F]{2}|[^%&\x22\\])))"))) {
        set req.http.x-plone-waf = "search-length CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Bot mitigation: scraping (OAT-011) and vulnerability scanning (OAT-014),
    # by user agent (CRS: scanner detection).
    #
    # A scraper on a proxy network (about 300 addresses at once) with this
    # truncated user agent.  Browsers send more.
    if (req.http.User-Agent == "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") {
        set req.http.x-plone-waf = "user-agent attack-reputation-scanner OAT-011";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    # The same, without the "(KHTML, like Gecko)" that Chrome and Safari always
    # send after AppleWebKit.  Cut off there: hundreds of cloud addresses at
    # once, scanning for .git, .env and the like.  With Chrome/ right after it:
    # a spam bot that posts to contact forms.  Google-Ads-Conversions leaves it
    # out too, but has no "(platform)" before AppleWebKit.
    if (req.http.User-Agent ~ "^Mozilla/5\.0 \([^)]*\) AppleWebKit/[0-9.]+( Chrome/|$)") {
        set req.http.x-plone-waf = "user-agent attack-reputation-scanner CAPEC-310 OAT-014";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    # The Censys scanner: not a search engine, it brings no visitors.  And
    # attack tools that name themselves (CRS 913100, scanner detection):
    # sqlmap, Nikto, Nuclei, ffuf, gobuster, DirBuster, WPScan, Nmap's
    # scripts, masscan, ZGrab, OpenVAS, Nessus (and its .nasl scripts),
    # Acunetix, Netsparker, Arachni, w3af, Jaeles, LeakIX (l9scan,
    # l9explore, l9tcpid), and the callback domains of Burp Collaborator and
    # interactsh in a user agent.
    if (req.http.User-Agent ~ "CensysInspect/" ||
        req.http.User-Agent ~ "(?i)\b(sqlmap|nikto|nuclei|fuzz faster u fool|gobuster|dirbuster|wpscan|nmap scripting engine|masscan|zgrab|nessus|acunetix|netsparker|arachni|w3af|jaeles|l9scan|l9explore|l9tcpid)\b|\bopenvas|\.nasl\b|\.(burpcollaborator\.net|oastify\.com|interact\.sh|oast\.(pro|live|site|online|fun|me))\b") {
        set req.http.x-plone-waf = "user-agent attack-reputation-scanner CAPEC-310 OAT-014";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    # Injection attacks in the User-Agent header.  No browser or crawler sends
    # these:
    # - SQL injection (SQLi, CWE-89): time-based blind (sleep(8), pg_sleep(1),
    #   waitfor delay '...') and UNION-based (union select);
    # - remote code execution (RCE) with Log4Shell (CVE-2021-44228): a JNDI
    #   lookup of Log4j, also obfuscated in nested lookups (${${lower:j}ndi:,
    #   ${::-j});
    # - RCE with Shellshock (CVE-2014-6271): () { :; };
    if (req.http.User-Agent ~ "(?i)\b(pg_)?sleep\s{0,5}\(\s{0,5}[0-9]+\s{0,5}\)|\bunion\s{1,10}(all\s{1,10})?select\s|waitfor\s{1,10}delay\s{1,10}'") {
        set req.http.x-plone-waf = "ua-attack attack-sqli CWE-89 CAPEC-66";
    } elseif (req.http.User-Agent ~ "\$\{(jndi:|[^}]{0,20}\$\{|::-)") {
        set req.http.x-plone-waf = "ua-attack attack-rce CWE-917 CVE-2021-44228";
    } elseif (req.http.User-Agent ~ "\(\)\s{0,5}\{\s{0,5}:\s{0,5};\s{0,5}\}\s{0,5};") {
        set req.http.x-plone-waf = "ua-attack attack-rce CWE-78 CVE-2014-6271";
    }
    if (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # A Referer that is only a host name (example.com).  Browsers always send a
    # URL with a scheme.  A scanner that looks for open directories on one site
    # after the other sends it, with the user agent of a normal Chrome.
    if (req.http.Referer ~ "(?i)^[a-z0-9-]+(\.[a-z0-9-]+)+/?$") {
        set req.http.x-plone-waf = "referer attack-reputation-scanner CAPEC-310 OAT-014";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    # Injection attacks in the Referer header (CRS: the attack rules on request
    # headers).  A Referer is a URL, in which browsers encode spaces: SQL
    # injection only with whitespace, or sleep( after an apostrophe, as an
    # attack sends it.  A visitor who searched for sleep(5) in Volto has it
    # unencoded in the Referer of the next page.
    if (req.http.Referer ~ "(?i)'[^']{0,40}\b(pg_)?sleep\s{0,5}\(\s{0,5}[0-9]|\bunion\s{1,10}(all\s{1,10})?select\s|waitfor\s{1,10}delay\s{1,10}'") {
        set req.http.x-plone-waf = "referer-attack attack-sqli CWE-89 CAPEC-66";
    } elseif (req.http.Referer ~ "\$\{(jndi:|[^}]{0,20}\$\{|::-)") {
        set req.http.x-plone-waf = "referer-attack attack-rce CWE-917 CVE-2021-44228";
    } elseif (req.http.Referer ~ "\(\)\s{0,5}\{\s{0,5}:\s{0,5};\s{0,5}\}\s{0,5};") {
        set req.http.x-plone-waf = "referer-attack attack-rce CWE-78 CVE-2014-6271";
    }
    if (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Remote code execution (RCE) in React Server Components, React2Shell
    # (CVE-2025-55182): a form that is deserialized (CWE-502) when it comes
    # with this header.  Only Next.js uses the header, Plone and Volto don't,
    # so Zope would read and answer the form.
    if (req.http.Next-Action) {
        set req.http.x-plone-waf = "header-attack attack-rce CWE-502 CVE-2025-55182";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Resource exhaustion (CWE-400): a Range with more than one range.  On a
    # cache hit Varnish serves only a single range, but a request it passes
    # (logged in, or the API) takes the Range to Plone.  Zope (OFS.Image)
    # puts every range in a multipart answer, without a limit on their number
    # and also when they overlap: bytes=0-,0-,0- sends the file three times.
    # Browsers and video players ask for one range; without the Range they
    # get the whole file.
    if (req.http.Range ~ ",") {
        unset req.http.Range;
    }

    # Method enforcement: CONNECT (open proxy probes, CWE-441), and TRACE and
    # TRACK (Cross-Site Tracing, XST, CAPEC-107).  (An absolute URL,
    # GET http://other.host/path, Varnish itself turns into a path and a
    # Host header, for which Traefik has no router.)
    if (req.method == "CONNECT") {
        set req.http.x-plone-waf = "method attack-generic CWE-441";
        call plone_waf_log;
        return (synth(405, "Method Not Allowed"));
    }
    if (req.method ~ "^(TRACE|TRACK)$") {
        set req.http.x-plone-waf = "method attack-generic CAPEC-107";
        call plone_waf_log;
        return (synth(405, "Method Not Allowed"));
    }

    # Interpretation conflict (CWE-436): the namespace ++api++ of plone.rest
    # ignores the name after it, so Plone takes /++api++x/@querystring-search
    # as an API request, but the rules below look for /++api++/ and would
    # skip it.  Browsers and Volto never send it.
    if (req.url ~ "^[^?]*/(\+|%2[bB]){2}api(\+|%2[bB]){2}(?!/|\?|$)") {
        set req.http.x-plone-waf = "api-namespace attack-protocol CWE-436";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }

    # Method enforcement, a positive security model: the methods of a browser
    # and of plone.restapi.  The others are those of WebDAV (PROPFIND, LOCK,
    # MKCOL, ...), or unknown.  PUT, PATCH, DELETE and OPTIONS are only for the
    # API, which is /++api++ or a request for JSON, as in plone.rest: outside
    # it Zope handles every method but GET, HEAD and POST as WebDAV, also PATCH,
    # which WebDAV doesn't have, with a server error on a view.  Scanners send
    # them, and Outlook sends OPTIONS for a link in a mail.
    # Except the preflight of CORS, an OPTIONS that browsers send to any path,
    # always with these two headers: without one of them plone.rest sees no
    # preflight.  A request for JSON as plone.rest decides
    # (lookup_service_id): an Accept with exactly one media type (a part
    # with a /), application/json, case-sensitive, parameters allowed.
    # A site that needs WebDAV allows it: ^software:webdav$ -> allow
    if ((req.method !~ "^(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE)$" ||
         (req.method ~ "^(PUT|PATCH|DELETE|OPTIONS)$" &&
          !(req.method == "OPTIONS" && req.http.Origin &&
            req.http.Access-Control-Request-Method) &&
          req.url !~ "^[^?]*/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|\?|$)" &&
          req.http.Accept !~ "^(?:[^,;/]*+(?:;[^,]*+)?,)*+[ \t]*application/json[ \t]*(?:;[^,]*+)?(?:,[^,;/]*+(?:;[^,]*+)?)*+$")) &&
        plone_allow.get("software:webdav") != "allow") {
        set req.http.x-plone-waf = "webdav attack-generic CWE-749";
        call plone_waf_log;
        return (synth(405, "Method Not Allowed"));
    }

    # Protocol enforcement: a Content-Type with a byte above 7F (CWE-172).
    # Zope takes the type with Python's strip(), which also removes the bytes
    # A0 (no-break space) and 85 (next line) that waitress lets through: for
    # Zope "application/x-www-form-urlencoded\xa0" is a form, while the rules
    # below, which trim only ASCII whitespace, would skip the body.  Browsers
    # and HTTP libraries send the type in ASCII.
    if (req.http.Content-Type ~ "[^\x00-\x7f]") {
        set req.http.x-plone-waf = "body-type attack-protocol CWE-172";
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }

    # XML-RPC (CWE-749): calls any method of Zope that can be published, and is
    # used to guess passwords (OAT-007 Credential Cracking).  Zope takes every
    # POST of text/xml for it.  Plone 6.2 refuses it by default, older versions
    # don't.
    # A site that needs XML-RPC allows it: ^software:xmlrpc$ -> allow
    if (req.method == "POST" && req.http.Content-Type ~ "(?i)text/xml" &&
        plone_allow.get("software:xmlrpc") != "allow") {
        set req.http.x-plone-waf = "xmlrpc attack-protocol CWE-749 OAT-007";
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }

    # The rules on the path come first, those on the query string
    # (plone_block_junk_query, b_start, sort_on) after them.
    set req.http.x-plone-path = regsub(req.url, "\?.*$", "");

    # Protocol enforcement: UTF-8 encoding abuse (CWE-176).  Invalid UTF-8
    # (bytes cut out of font files and the like) gives a server error in Zope.
    # Valid sequences are removed, a high byte left over is invalid.
    if (regsuball(req.http.x-plone-path,
            "(?i)%(c[2-9a-f]|d[0-9a-f])%[89ab][0-9a-f]|%e[0-9a-f](%[89ab][0-9a-f]){2}|%f[0-4](%[89ab][0-9a-f]){3}",
            "") ~ "(?i)%[89a-f][0-9a-f]") {
        set req.http.x-plone-waf = "utf-8 attack-protocol CWE-176";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Path traversal (CWE-22): a dot segment, . or .. (also %2e, and after
    # %2f, which the WSGI server decodes to /).  Zope resolves them itself
    # (BaseRequest.traverse): /umbraco/../portal_catalog/manage_main is
    # /portal_catalog/manage_main, behind the allow list of /umbraco.
    # Browsers and HTTP libraries remove dot segments before they send a URL.
    if (req.http.x-plone-path ~ "(?i)(?:/|%2f)(?:\.|%2e){1,2}(?:/|%2f|$)") {
        set req.http.x-plone-waf = "dot-segment attack-lfi CWE-22 CAPEC-126";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # The path rules, unless an exclusion for a false positive applies: the
    # other software that the path belongs to is in the allow list, and is
    # then behind this Varnish too, where the names of Plone mean something
    # else (/jenkins/manage); or the path is, and then the rules of
    # plone_block_junk_system still apply.
    call plone_detect_software;
    if (req.http.x-plone-software &&
        plone_allow.get("software:" + req.http.x-plone-software) == "allow") {
        set req.http.x-plone-waf = "allowed";
        call plone_waf_log;
    } elseif (plone_allow.get(req.http.x-plone-path) == "allow") {
        call plone_block_junk_system;
        set req.http.x-plone-waf = "allowed";
        call plone_waf_log;
    } elseif (req.http.x-plone-software) {
        set req.http.x-plone-waf = "software:" + req.http.x-plone-software +
            " CWE-425 CAPEC-87 OAT-014";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    } else {
        call plone_block_junk_path;
        call plone_block_junk_system;
    }
    call plone_block_api;
    unset req.http.x-plone-software;
    unset req.http.x-plone-path;

    call plone_block_junk_query;

    # Input validation (CWE-20), a positive security model: only integers.
    # The Zope converter of b_start:int (also URL encoded, b_start%3Aint)
    # gives a server error in Plone for a value that is not an integer
    # (empty, letters, injection attempts).
    if (req.url ~ "[?&]b_start(:|%3[aA])int=([^&]*[^0-9&][^&]*)?(&|$)") {
        set req.http.x-plone-waf = "b_start CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # HTTP Parameter Pollution (HPP, CAPEC-460, CWE-235).
    # b_start more than once, or as a list (b_start:int:list): Zope passes
    # a list, and the batch code that expects a number gives a server error.
    # Crawlers that keep appending &b_start:int=12 to the links they follow.
    if (req.url ~ "[?&]b_start(:|%3[aA]|=)[^#]*&b_start(:|%3[aA]|=)" ||
        req.url ~ "(?i)[?&]b_start(:|%3a)([a-z]+(:|%3a))?list(=|&|$)") {
        set req.http.x-plone-waf = "b_start attack-protocol CWE-235 CAPEC-460";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Input validation (CWE-20), a positive security model: an allowlist of
    # characters.  sort_on is the name of a catalog index: letters, digits and
    # _.  Other values (SQL injection, markup) give a server error in the
    # catalog.
    if (req.url ~ "[?&]sort_on=[^&]*[^A-Za-z0-9_&]") {
        set req.http.x-plone-waf = "sort_on CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Virtual patches (CWE-20) for requests that give a server error in every
    # Plone release, until the fixes upstream are released for every
    # version that plone-varnish supports.  Plone and Volto never send them.
    #
    # sort_on on a text index: ZCatalog sorts only on an index with
    # documentToKeyMap, and the ZCTextIndexes of every Plone site (Title,
    # Description, SearchableText) have none (CatalogError).  CMFPlone
    # drops a name that is no index (sort_on=title works), so only these
    # three, case-sensitively.  Also with a converter (sort_on:list=Title,
    # sort_on:tokens=sortable_title+Title) and repeated: Zope makes a list,
    # and the catalog sorts on each name in it.  plone/Products.CMFPlone#4440.
    # The JSON of @querystring-search: plone_block_junk_json and
    # plone_block_api_query.
    if (req.url ~ "[?&]sort_on(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?:Title|Description|SearchableText)(?:&|$)" ||
        req.url ~ "[?&]sort_on(?:(?::|%3[aA])[A-Za-z0-9_-]+)*?(?::|%3[aA])(?:tokens|lines)(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?:[^&]*?(?:\+|%20|%09|%0[aAdD]))?(?:Title|Description|SearchableText)(?:\+|%20|%09|%0[aAdD]|&|$)") {
        set req.http.x-plone-waf = "sort_on-text CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # The other sort parameters that the catalog fails on.  ZCatalog also
    # reads sort-on, sort-order and sort-limit, before sort_on and the
    # others, and CMFPlone filters only sort_on: plone.restapi's @search
    # passes them on (a CatalogError for an index that can't sort or does
    # not exist).  sort_order or sort_limit with a converter or a record
    # (sort_order:list:int=1, sort_order.x:records=a, sort_limit:int=x):
    # ZCatalog takes only text as an order, and a number as a limit
    # (@search, @@querybuilder_html_results).  And a criterion on a sort
    # parameter (query.i:records=sort-on), which plone.app.querystring
    # passes to the catalog as a record: @@querybuilder_html_results and
    # @@querybuildernumberofresults.  plone/Products.CMFPlone#4441.
    # The JSON of @querystring-search: plone_block_junk_json and
    # plone_block_api_query.
    if (req.url ~ "[?&]sort(?:(?:-|%2[dD])(?:on|order|limit)(?:[:.=&]|%3[aA]|%2[eE]|$)|_(?:order|limit)(?:[:.]|%3[aA]|%2[eE]))" ||
        req.url ~ "[?&]query(?:\.|%2[eE])i(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=sort(?:[-_]|%2[dD])(?:on|order|limit)(?:&|$)") {
        set req.http.x-plone-waf = "sort-param CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # The operator of an index (Subject.operator=x, also as a record,
    # Subject.operator:record=x) other than and or or: ZCatalog takes only
    # those (in any case), and raises a ValueError for anything else, also
    # in Classic UI's @@search.  plone/plone.restapi#2116.
    if (req.url ~ "[?&][A-Za-z0-9_]++(?:\.|%2[eE])operator(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+(?:=(?!(?i:and|or)(?:&|$))|&|$)") {
        set req.http.x-plone-waf = "operator CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # HTTP Parameter Pollution (CWE-235): SearchableText more than once, or
    # with a converter that makes a list (:list, :tokens, :lines) or a
    # record.  plone.restapi's @search and Classic UI's @@search and
    # @@ajax-search take it as text, and fail on a list or a record.
    # :default is only used without another value.  plone/plone.restapi#2116.
    if (req.url ~ "[?&]SearchableText(?:(?::|%3[aA])[A-Za-z0-9_-]+)*?(?::|%3[aA])(?:list|tokens|lines)(?::|%3[aA]|=|&|$)" ||
        req.url ~ "[?&]SearchableText(?:\.|%2[eE])[^&=]*?(?::|%3[aA])records?(?::|%3[aA]|=|&|$)" ||
        req.url ~ "[?&]SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|$))(?=[:=&]|%3[aA]|$)[^#]*&SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|$))(?::|%3[aA]|=|&|$)") {
        set req.http.x-plone-waf = "SearchableText attack-protocol CWE-235 CAPEC-460";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # Once in the query string: Zope adds a form in the body to it, so once
    # more there makes a list (plone_block_junk_body).
    if (req.url ~ "[?&]SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|$))(?=[:=&]|%3[aA]|$)") {
        set req.http.x-plone-text = "1";
    }

    call plone_block_junk_body;
    unset req.http.x-plone-text;
    unset req.http.x-plone-api-keys;
}

# Protocol enforcement: a multipart form that Zope can't read (CWE-20), which
# gives a BadRequest or a server error in Plone.  Three rules:
#
#     body-multipart           no boundary, other text right in front of the
#                              first one, or something else than a line break
#                              (CRLF) after one
#     body-multipart-header    the headers of a part
#     body-multipart-end       cut off: no boundary with -- after it
#
# The form is right, so Zope gets it, when it is only too big for Zope: more
# than 1024 parts, or more than 1 MB in small fields.
#
# These are regular expressions of Rust (vmod_rers), with the boundary of the
# request in them.  They take a time that is linear in the size of the body, and
# have no lookahead: "not this word" is written out, letter by letter.  Side by
# side, not nested: they are compiled for each form, on the stack of a worker
# thread, and nested 19 deep that overflows (80k by default) and Varnish
# crashes.  One that can't be compiled matches nothing, without an error: every
# line has a test in tests/multipart.vtc.
sub plone_block_junk_multipart {
    # plone_block_junk_body has checked the boundary: there is one, a token or
    # printable ASCII in quotes without a backslash.
    set req.http.x-plone-boundary = regsub(req.http.Content-Type,
        "(?i)^.*; *boundary *= *(?:([A-Za-z0-9!#$%&'*+.^_`|~-]+)|\x22([ !#-\[\]-~]+)\x22).*$", "\1\2");
    set req.http.x-plone-boundary = regsuball(req.http.x-plone-boundary,
        "([.*+?()|{}^$\[\]])", "\\\1");

    # The first boundary, with what is in front of it in group 1 when that is
    # right: the start of the body, or a CRLF.
    if (!plone_multipart.capture_req_body("(?-u)(?:(\A--|\r\n--)|--)" + req.http.x-plone-boundary)) {
        set req.http.x-plone-waf = "body-multipart-end attack-protocol CWE-20";
    } elseif (plone_multipart.group(1) !~ "--") {
        set req.http.x-plone-waf = "body-multipart attack-protocol CWE-20";
    } elseif (!plone_multipart.capture_req_body("(?-u)(?:\A|\r\n)--" + req.http.x-plone-boundary + "--")) {
        set req.http.x-plone-waf = "body-multipart-end attack-protocol CWE-20";
    }
    # After a boundary: no line break and no --.  Or a line break (group 1)
    # and a header section that is not right.
    elseif (plone_multipart.capture_req_body("(?-u)(?:\A|\r\n)--" + req.http.x-plone-boundary +
        "(?:[^\r-]|\r[^\n]|-[^-]|(\r\n)(?i:" +
            # A line of more than 4224 characters: the limit of Zope.  Or more
            # than 32 lines.  These come first: they end the search, and
            # without them a long header section takes a second for each 5 MB.
            "(?:[^\r\n]+\r\n){0,31}?[^\r\n]{4225}|(?:[^\r\n]+\r\n){32}[^\r\n]|" +
            # The first line is a continuation of a header.
            "[ \t]|" +
            # No Content-Disposition: only headers with another name.
            "(?:(?:[-0-9A-Za-z_&&[^c]][-0-9A-Za-z_]*|c(?:[-0-9A-Za-z_&&[^o]][-0-9A-Za-z_]*)?|co(?:[-0-9A-Za-z_&&[^n]][-0-9A-Za-z_]*)?|con(?:[-0-9A-Za-z_&&[^t]][-0-9A-Za-z_]*)?|cont(?:[-0-9A-Za-z_&&[^e]][-0-9A-Za-z_]*)?|conte(?:[-0-9A-Za-z_&&[^n]][-0-9A-Za-z_]*)?|conten(?:[-0-9A-Za-z_&&[^t]][-0-9A-Za-z_]*)?|content(?:[0-9A-Za-z_][-0-9A-Za-z_]*)?|content-(?:[-0-9A-Za-z_&&[^d]][-0-9A-Za-z_]*)?|content-d(?:[-0-9A-Za-z_&&[^i]][-0-9A-Za-z_]*)?|content-di(?:[-0-9A-Za-z_&&[^s]][-0-9A-Za-z_]*)?|content-dis(?:[-0-9A-Za-z_&&[^p]][-0-9A-Za-z_]*)?|content-disp(?:[-0-9A-Za-z_&&[^o]][-0-9A-Za-z_]*)?|content-dispo(?:[-0-9A-Za-z_&&[^s]][-0-9A-Za-z_]*)?|content-dispos(?:[-0-9A-Za-z_&&[^i]][-0-9A-Za-z_]*)?|content-disposi(?:[-0-9A-Za-z_&&[^t]][-0-9A-Za-z_]*)?|content-disposit(?:[-0-9A-Za-z_&&[^i]][-0-9A-Za-z_]*)?|content-dispositi(?:[-0-9A-Za-z_&&[^o]][-0-9A-Za-z_]*)?|content-dispositio(?:[-0-9A-Za-z_&&[^n]][-0-9A-Za-z_]*)?|content-disposition[-0-9A-Za-z_]+)[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*\r\n(?:[ \t][^\x00-\x08\x0a-\x1f\x7f]*\r\n)*)*\r\n|" +
            # After zero or more headers that are right:
            "(?:[-0-9A-Za-z_]+[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*\r\n(?:[ \t][^\x00-\x08\x0a-\x1f\x7f]*\r\n)*)*(?:" +
                # A line without a name and a colon.
                "[^-0-9A-Za-z_\r \t]|\r[^\n]|[-0-9A-Za-z_]+(?:[^-0-9A-Za-z_: \t]|[ \t]+[^: \t])|" +
                # A control character or half a line break in a value, or an
                # empty continuation (at the first line, see above).
                "[-0-9A-Za-z_]+[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*(?:[\x00-\x08\x0a-\x0c\x0e-\x1f\x7f]|\r[^\n])|[ \t][^\x00-\x08\x0a-\x1f\x7f]*(?:[\x00-\x08\x0a-\x0c\x0e-\x1f\x7f]|\r[^\n])|[ \t]+\r\n|" +
                # A Content-Disposition that is not form-data.
                "content-disposition[ \t]*:(?:[ \t]|\r\n[ \t])*(?:(?:[^f \t\r]|f[^o]|fo[^r]|for[^m]|form[^-]|form-[^d]|form-d[^a]|form-da[^t]|form-dat[^a]|form-data[ \t]*[^; \t\r])|\r\n[^ \t])|" +
                # A name of a field or file that is not UTF-8.
                "content-disposition[ \t]*:(?:(?u:[^\r\n])|\r\n[ \t])*(?:[\x80-\xc1\xf5-\xff]|[\xc2-\xdf][^\x80-\xbf]|\xe0[^\xa0-\xbf]|\xed[^\x80-\x9f]|[\xe1-\xec\xee\xef][^\x80-\xbf]|[\xe0-\xef][\x80-\xbf][^\x80-\xbf]|\xf0[^\x90-\xbf]|\xf4[^\x80-\x8f]|[\xf1-\xf3][^\x80-\xbf]|[\xf0-\xf4][\x80-\xbf][^\x80-\xbf]|[\xf0-\xf4][\x80-\xbf]{2}[^\x80-\xbf])|" +
                # A Content-Length that is not a number.
                "content-length[ \t]*:[ \t]*(?:[^0-9 \t]|0[0-9]|[0-9]+[^0-9\r]))|" +
            # More than 8 headers: the limit of Zope.
            "(?:[-0-9A-Za-z_]+[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*\r\n(?:[ \t][^\x00-\x08\x0a-\x1f\x7f]*\r\n)*){8}[-0-9A-Za-z_]))")) {
        if (plone_multipart.group(1) ~ "\r") {
            set req.http.x-plone-waf = "body-multipart-header attack-protocol CWE-20";
        } else {
            set req.http.x-plone-waf = "body-multipart attack-protocol CWE-20";
        }
    }
    # Protocol enforcement: the charset of a part (CWE-172).  Zope decodes the
    # value of a part with the charset of its own Content-Type, and in UTF-7,
    # UTF-16 or EBCDIC (cp037) the rules for the fields don't see it.  The
    # same charsets as for the request: UTF-8, ASCII and Latin-1, written out
    # letter by letter.  Browsers send none.
    elseif (plone_multipart.capture_req_body("(?-u)(?:\A|\r\n)--" + req.http.x-plone-boundary +
        "\r\n(?:[^\r\n]+\r\n)*?(?i:content-type)[ \t]*:(?:[^\r\n]|\r\n[ \t])*?(?i:charset)[ \t]*=[ \t]*(?i:\x22\x22|\x22?(?:" +
            "[-0-9A-Za-z!#$%&'*+.^_`|~&&[^ailu]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "[; \t\r]|" +
            "a[-0-9A-Za-z!#$%&'*+.^_`|~&&[^s]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "a[\x22; \t\r]|" +
            "i[-0-9A-Za-z!#$%&'*+.^_`|~&&[^s]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "i[\x22; \t\r]|" +
            "l[-0-9A-Za-z!#$%&'*+.^_`|~&&[^a]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "l[\x22; \t\r]|" +
            "u[-0-9A-Za-z!#$%&'*+.^_`|~&&[^st]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "u[\x22; \t\r]|" +
            "as[-0-9A-Za-z!#$%&'*+.^_`|~&&[^c]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "as[\x22; \t\r]|" +
            "is[-0-9A-Za-z!#$%&'*+.^_`|~&&[^o]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "is[\x22; \t\r]|" +
            "la[-0-9A-Za-z!#$%&'*+.^_`|~&&[^t]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "la[\x22; \t\r]|" +
            "us[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us[\x22; \t\r]|" +
            "ut[-0-9A-Za-z!#$%&'*+.^_`|~&&[^f]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "ut[\x22; \t\r]|" +
            "asc[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "asc[\x22; \t\r]|" +
            "iso[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-8_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso[\x22; \t\r]|" +
            "lat[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "lat[\x22; \t\r]|" +
            "us-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^a]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-[\x22; \t\r]|" +
            "utf[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-8_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "utf[\x22; \t\r]|" +
            "asci[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "asci[\x22; \t\r]|" +
            "iso-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-[\x22; \t\r]|" +
            "iso8[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8[\x22; \t\r]|" +
            "iso_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_[\x22; \t\r]|" +
            "lati[-0-9A-Za-z!#$%&'*+.^_`|~&&[^n]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "lati[\x22; \t\r]|" +
            "us-a[-0-9A-Za-z!#$%&'*+.^_`|~&&[^s]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-a[\x22; \t\r]|" +
            "utf-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "utf-[\x22; \t\r]|utf8[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "utf_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "utf_[\x22; \t\r]|ascii[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-8[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8[\x22; \t\r]|" +
            "iso88[-0-9A-Za-z!#$%&'*+.^_`|~&&[^5]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso88[\x22; \t\r]|" +
            "iso_8[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8[\x22; \t\r]|" +
            "latin[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-1_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "latin[\x22; \t\r]|" +
            "us-as[-0-9A-Za-z!#$%&'*+.^_`|~&&[^c]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-as[\x22; \t\r]|utf-8[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "utf_8[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-88[-0-9A-Za-z!#$%&'*+.^_`|~&&[^5]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-88[\x22; \t\r]|" +
            "iso885[-0-9A-Za-z!#$%&'*+.^_`|~&&[^9]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso885[\x22; \t\r]|" +
            "iso_88[-0-9A-Za-z!#$%&'*+.^_`|~&&[^5]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_88[\x22; \t\r]|" +
            "latin-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "latin-[\x22; \t\r]|latin1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "latin_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "latin_[\x22; \t\r]|" +
            "us-asc[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-asc[\x22; \t\r]|" +
            "iso-885[-0-9A-Za-z!#$%&'*+.^_`|~&&[^9]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-885[\x22; \t\r]|" +
            "iso8859[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8859[\x22; \t\r]|" +
            "iso_885[-0-9A-Za-z!#$%&'*+.^_`|~&&[^9]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_885[\x22; \t\r]|latin-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "latin_1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "us-asci[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-asci[\x22; \t\r]|" +
            "iso-8859[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8859[\x22; \t\r]|" +
            "iso8859-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8859-[\x22; \t\r]|" +
            "iso8859_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8859_[\x22; \t\r]|" +
            "iso_8859[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8859[\x22; \t\r]|us-ascii[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-8859-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8859-[\x22; \t\r]|" +
            "iso-8859_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8859_[\x22; \t\r]|iso8859-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso8859_1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso_8859-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8859-[\x22; \t\r]|" +
            "iso_8859_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8859_[\x22; \t\r]|iso-8859-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-8859_1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso_8859-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso_8859_1[-0-9A-Za-z!#$%&'*+.^_`|~]+" +
        "))")) {
        set req.http.x-plone-waf = "body-charset attack-protocol CWE-172";
    }
    unset req.http.x-plone-boundary;
    # A match keeps a copy of the whole body until the end of the request:
    # another match replaces it.
    if (plone_multipart.capture("", "")) {
    }
}

# The rules of plone_block_junk_query for a form in the request body
# (virtual patching of Plone Security Hotfix 20261215).  Zope reads the fields
# of a form body like those of the query string, so a :method in the body
# calls a tool just the same:
#
#     POST /    plone_utils/deleteObjectsByPaths:method=1&paths:list=/Plone
#
# Zope reads the body of a POST, PUT or PATCH as a form when it is
# urlencoded or multipart/form-data, or has no Content-Type.  plone.restapi
# reads any other body of an API request as JSON, whatever its Content-Type,
# and the field data of a multipart form too: the rules for JSON below.  Not
# a TUS upload (application/offset+octet-stream), which is a file.
#
# The body is buffered in Varnish to read it, up to 10 MB, and a bigger one
# is refused.  A site where editors upload bigger files raises the limit in
# its own vcl_init (Volto sends files as JSON):
#
#     sub vcl_init {
#         var.global_set("plone_body_limit", "100MB");
#     }
#
# bodyaccess.rematch_req_body gives 1 for a match, 0 for none, and -1 when
# the regular expression fails (match limit, JIT stack: a body made for
# that).  So an error blocks: a rule that blocks on a match tests != 0, a
# positive model (the body must match) != 1.  Only a signal for a limit or
# another rule (x-plone-login, x-plone-nomail, x-plone-fts) tests == 1.
sub plone_block_junk_body {
    unset req.http.x-plone-json;
    # Protocol enforcement: a multipart form without a body, or without one
    # boundary that the rules can check (CWE-20), see
    # plone_block_junk_multipart.  Zope reads the parameters from left to
    # right ("; *name *= *"), so the rules take the same boundary only when
    # there is one boundary parameter, with no quote in front of it (a
    # "; boundary=" inside a quoted value is no parameter for Zope), and it is
    # a token or printable ASCII in quotes without a backslash.  Browsers and
    # HTTP libraries send one token (----WebKitFormBoundary...).
    if (req.method ~ "^(POST|PUT|PATCH|DELETE)$" &&
        req.http.Content-Type ~ "(?i)^\s*multipart/form-data\s*(;|$)" &&
        ((req.method != "DELETE" && !req.http.Transfer-Encoding && std.integer(req.http.Content-Length, 0) == 0) ||
         req.http.Content-Type !~ "(?i); *boundary *= *(?:[A-Za-z0-9!#$%&'*+.^_`|~-]+|\x22[ !#-\[\]-~]+\x22) *(?:;|$)" ||
         req.http.Content-Type ~ "(?i); *boundary *=[\s\S]*; *boundary *=" ||
         req.http.Content-Type ~ "\x22[\s\S]*; *(?i:boundary) *=")) {
        set req.http.x-plone-waf = "body-multipart attack-protocol CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # Zope keeps the body of every method but GET, and the login of
    # plone.restapi (JWT) reads a login and password from a JSON body
    # whatever the method: for the other methods (OPTIONS, HEAD, ...) only
    # that is read, below.
    if (req.method == "GET" ||
        (!req.http.Transfer-Encoding && std.integer(req.http.Content-Length, 0) == 0)) {
        return;
    }
    # The type up to the ;, as Zope takes it.  Two Content-Type headers are
    # joined, as the WSGI server does (std.collect in plone_block_junk).
    set req.http.x-plone-form = std.tolower(regsuball(
        regsub(req.http.Content-Type, ";.*$", ""), "^\s+|\s+$", ""));
    # An API request, as plone.rest sees it: /++api++, or JSON in Accept.
    # plone.restapi reads the body as JSON whatever the type, also without
    # one or as an urlencoded form (and Zope reads those as a form: they get
    # both rules).  Not the chunks of a TUS upload, which are a file.  Not a
    # view (@@): plone.rest has no service there, and Classic UI uploads
    # files to one with JSON in Accept (pat-upload).  A body of JSON on any
    # other path is read for a login and password: the login of
    # plone.restapi (JWT) parses it (plone_block_junk_json_parse).
    if (req.url ~ "^[^?]*/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|\?|$)" ||
        (req.http.Accept ~ "(?i)application/json" &&
         req.url !~ "^[^?]*/(@|%40){2}")) {
        if (req.http.x-plone-form != "application/offset+octet-stream") {
            set req.http.x-plone-json = "1";
        }
    } elseif (req.http.x-plone-form == "application/json") {
        # Only for the login and password below.
        set req.http.x-plone-json = "login";
    }
    if (req.method !~ "^(POST|PUT|PATCH|DELETE)$") {
        if (req.http.x-plone-form != "application/json") {
            unset req.http.x-plone-form;
            unset req.http.x-plone-json;
            return;
        }
        set req.http.x-plone-json = "login";
    }
    if (req.http.x-plone-form !~ "^(multipart/form-data|application/x-www-form-urlencoded|application/x-url-encoded)?$" &&
        !req.http.x-plone-json) {
        unset req.http.x-plone-form;
        return;
    }

    # Protocol enforcement: the charset of a form (CWE-172, encoding error).
    # Zope decodes an urlencoded form with the charset of the Content-Type,
    # and in UTF-7, UTF-16 or EBCDIC (cp037) the rules below don't find the
    # names.  A multipart form is decoded part by part, with the charset of
    # each part (plone_block_junk_multipart); the one of the request counts
    # too.  Browsers send none, or UTF-8.  Not for JSON: plone.restapi takes
    # the encoding from the body (plone_block_junk_json).
    if (req.http.x-plone-form ~ "^(multipart/form-data|application/x-www-form-urlencoded|application/x-url-encoded)?$" &&
        req.http.Content-Type ~ "(?i)charset\s*+=\s*+\x22?+(?!(utf[-_]?8|(us-)?ascii|iso[-_]?8859[-_]1|latin[-_]?1)\x22?\s*(;|,|$))") {
        set req.http.x-plone-waf = "body-charset attack-protocol CWE-172";
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }

    # Resource exhaustion (CWE-770): Varnish keeps the body in memory while
    # it reads it.  A bigger body can't be read, and is refused: by its
    # Content-Length with a 413, and a chunked one, when it turns out too big,
    # with a 400 from Varnish itself.
    if (std.bytes(req.http.Content-Length, 0B) > std.bytes(var.global_get("plone_body_limit"), 10MB) ||
        !std.cache_req_body(std.bytes(var.global_get("plone_body_limit"), 10MB))) {
        set req.http.x-plone-waf = "body-size attack-protocol CWE-770";
        call plone_waf_log;
        return (synth(413, "Content Too Large"));
    }

    if (req.http.x-plone-json == "1") {
        call plone_block_junk_json;
    } elseif (req.http.x-plone-json == "login") {
        call plone_block_junk_json_parse;
    }
    # A login and a password anywhere but in POST @login: the login of
    # plone.restapi (JWT) reads them from any JSON body (ratelimit-login).
    # On another path a body with a letter as an escape (\u0070assword)
    # counts too: the rule of plone_block_junk_json that refuses it is for
    # the REST API only.
    if (req.http.x-plone-json && !req.http.x-plone-waf &&
        req.http.x-plone-api-keys != "login" &&
        ((bodyaccess.rematch_req_body("\x22login\x22\s*+:") == 1 &&
          bodyaccess.rematch_req_body("\x22password\x22\s*+:") == 1) ||
         (req.http.x-plone-json == "login" &&
          bodyaccess.rematch_req_body("(?i)(?<!\\)(?:\\\\)*+\\u00(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") == 1))) {
        set req.http.x-plone-login = "1";
    }
    if (req.http.x-plone-waf) {
    } elseif (req.http.x-plone-form == "multipart/form-data") {
        # Exposed dangerous methods (CWE-749): a part named with :method or
        # :action.  Zope decodes no other characters in these names.
        # Plone's own forms with :action are urlencoded, those with :method
        # are in the ZMI.
        if (bodyaccess.rematch_req_body("(?im)^content-disposition\s*:(?:[^\r\n]|\r?\n[ \t])*:(default_)?(method|action)\b") != 0) {
            set req.http.x-plone-waf = "body-system CWE-749 CAPEC-1";
        }
        # The security filter of the catalog (CWE-639), as a field name, and
        # as the start of a value (query.i:records=allowedRolesAndUsers_range
        # for @@querybuilder_html_results), as for an urlencoded form.
        elseif (bodyaccess.rematch_req_body("(?im)^content-disposition\s*:(?:[^\r\n]|\r?\n[ \t])*allowedRolesAndUsers") != 0 ||
                bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?i:allowedRolesAndUsers)") != 0) {
            set req.http.x-plone-waf = "body-catalog CWE-639";
        }
        else {
            call plone_block_junk_multipart;
        }
    } elseif (req.http.x-plone-form ~ "^(application/x-www-form-urlencoded|application/x-url-encoded)?$") {
        # Exposed dangerous methods (CWE-749): any field with :method in its
        # name, whatever it calls: only the forms of the ZMI have one, and
        # those are used on the backend itself.  A field with :action, when
        # that field (name or value) has a system object of
        # plone_block_junk_system or a letter, digit or _ URL encoded: Plone's
        # own fields with :action (portlets, content rules) name a view.  And
        # a name with one encoded, which would hide the marker: browsers
        # never encode them (URL encoding abuse, CWE-177).
        if (bodyaccess.rematch_req_body("(?:^|&)[^&=]*?(?::|%3[aA])(?:default_)?method(?:[=&:.]|%3[aAdD]|%2[eE]|$)") != 0 ||
            bodyaccess.rematch_req_body("(?:^|&)(?=[^&]*?(?::|%3[aA])(?:default_)?action(?:[=&:.]|%3[aAdD]|%2[eE]|$))[^&]*?(?:(?:^|(?<=[&=/:])|%2[fF]|%3[aAdD])(?:portal_[A-Za-z0-9_]+|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(?:_[A-Za-z0-9_]+)?)(?:[/:=&]|%2[fF]|%3[aAdD]|$)|%(?i:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f))") != 0) {
            set req.http.x-plone-waf = "body-system CWE-749 CAPEC-1";
        }
        # The same with a view of an add-on that plone_block_junk_path blocks
        # (metrics:action=1).
        elseif (bodyaccess.rematch_req_body("(?:^|&)(?=[^&]*?(?::|%3[aA])(?:default_)?action(?:[=&:.]|%3[aAdD]|%2[eE]|$))[^&]*?(?:^|(?<=[&=/:@])|(?<=%40|%2[bBfF]|%3[aAdD]))(?:metrics|captcha(?:-|%2[dD])verify)(?:(?:/|%2[fF])(?:\.|%2[eE])?)*+(?:[:=&]|%3[aAdD]|$)") != 0) {
            set req.http.x-plone-waf = "body-system CWE-749 CAPEC-1";
        }
        # A service of plone.rest by its view name in a field with :action,
        # which Zope publishes (see plone_block_api), as its value or as its
        # name (POST_application_json_@workflow/publish:action=1): the rules
        # for the REST API would not see it.  Also when the body is JSON as
        # well (plone.restapi reads it).
        elseif (bodyaccess.rematch_req_body("(?:^|&)(?=[^&]*?(?::|%3[aA])(?:default_)?action(?:[=&:.]|%3[aAdD]|%2[eE]|$))[^&]*?(?:(?<![A-Za-z0-9_])|(?<=%40|%2[bBdDfF]|%3[dD]))(?:GET|POST|PUT|PATCH|DELETE|OPTIONS)_(?:application|text|multipart|\*)_") != 0) {
            set req.http.x-plone-waf = "api-service attack-protocol CWE-436";
        }
        elseif (bodyaccess.rematch_req_body("(?i)(?:^|&)(?>[^&=%]*+(?:%(?!(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f))[^&=%]*+)*+)%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") != 0) {
            set req.http.x-plone-waf = "body-system attack-protocol CWE-177";
        }
        # The security filter of the catalog (CWE-639): the same as in the
        # query string.
        elseif (bodyaccess.rematch_req_body("(?i)allowedRolesAndUsers") != 0) {
            set req.http.x-plone-waf = "body-catalog CWE-639";
        }
        # URL encoding abuse (CWE-177): a letter, digit or _ URL encoded in a
        # value, which hides a name from the rules above, such as
        # query.i:records=%61llowedRolesAndUsers_range.  Browsers never
        # encode them.
        elseif (bodyaccess.rematch_req_body("(?i)%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") != 0) {
            set req.http.x-plone-waf = "body-encoded attack-protocol CWE-177";
        }
    }
    # The virtual patches of plone_block_junk for sort_on (sort_on-text),
    # the other sort parameters (sort-param), the operator of an index
    # (operator) and SearchableText, in a form in the body: Zope reads it
    # like the query string (a POST to @@search).
    # SearchableText also counts once in the query string (x-plone-text).
    # In multipart, Zope decodes nothing in a name.
    if (req.http.x-plone-waf) {
    } elseif (req.http.x-plone-form == "multipart/form-data") {
        if (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?sort_on(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?:Title|Description|SearchableText)\r?\n--") != 0 ||
            bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?sort_on(?::[A-Za-z0-9_-]+)*?:(?:tokens|lines)(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?:(?!(?:Title|Description|SearchableText)\s)\S*+\s++(?!(?<=\n)--))*+(?:Title|Description|SearchableText)\s") != 0) {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?sort(?:-(?:on|order|limit)(?=[\x22;\s:.]|$)|_(?:order|limit)[:.])") != 0 ||
                  bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?query\.i(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\nsort[-_](?:on|order|limit)\r?\n--") != 0) {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?[A-Za-z0-9_]++\.operator(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?!(?i:and|or)\r?\n--)") != 0) {
            set req.http.x-plone-waf = "operator CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?:(?::[A-Za-z0-9_-]+)*?:(?:list|tokens|lines)|\.[^\x22;\s]*?:records?)(?=[\x22;\s]|$)") != 0 ||
                  bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?!:default(?=[\x22;\s]|$))(?=[\x22;\s:]|$)[\s\S]*?(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?!:default(?=[\x22;\s]|$))(?=[\x22;\s:]|$)") != 0 ||
                  (req.http.x-plone-text && bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?!:default(?=[\x22;\s]|$))(?=[\x22;\s:]|$)") != 0)) {
            set req.http.x-plone-waf = "SearchableText attack-protocol CWE-235 CAPEC-460";
        }
    } elseif (req.http.x-plone-form ~ "^(application/x-www-form-urlencoded|application/x-url-encoded)?$") {
        if (bodyaccess.rematch_req_body("(?:\A|&)sort_on(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?:Title|Description|SearchableText)(?:&|\z)") != 0 ||
            bodyaccess.rematch_req_body("(?:\A|&)sort_on(?:(?::|%3[aA])[A-Za-z0-9_-]+)*?(?::|%3[aA])(?:tokens|lines)(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?:[^&]*?(?:\+|%20|%09|%0[aAdD]))?(?:Title|Description|SearchableText)(?:\+|%20|%09|%0[aAdD]|&|\z)") != 0) {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?:\A|&)sort(?:(?:-|%2[dD])(?:on|order|limit)(?:[:.=&]|%3[aA]|%2[eE]|\z)|_(?:order|limit)(?:[:.]|%3[aA]|%2[eE]))") != 0 ||
                  bodyaccess.rematch_req_body("(?:\A|&)query(?:\.|%2[eE])i(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=sort(?:[-_]|%2[dD])(?:on|order|limit)(?:&|\z)") != 0) {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?:\A|&)[A-Za-z0-9_]++(?:\.|%2[eE])operator(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+(?:=(?!(?i:and|or)(?:&|\z))|&|\z)") != 0) {
            set req.http.x-plone-waf = "operator CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?:\A|&)SearchableText(?:(?:(?::|%3[aA])[A-Za-z0-9_-]+)*?(?::|%3[aA])(?:list|tokens|lines)(?::|%3[aA]|=|&|\z)|(?:\.|%2[eE])[^&=]*?(?::|%3[aA])records?(?::|%3[aA]|=|&|\z))") != 0 ||
                  bodyaccess.rematch_req_body("(?:\A|&)SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|\z))(?=[:=&]|%3[aA]|\z)[\s\S]*?&SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|\z))(?=[:=&]|%3[aA]|\z)") != 0 ||
                  (req.http.x-plone-text && bodyaccess.rematch_req_body("(?:\A|&)SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|\z))(?=[:=&]|%3[aA]|\z)") != 0)) {
            set req.http.x-plone-waf = "SearchableText attack-protocol CWE-235 CAPEC-460";
        }
    }
    # A password in a form on any page: PAS takes __ac_name and
    # __ac_password from every request (ratelimit-login).  Also with a
    # converter, its : URL encoded too (Zope decodes the name).
    if (!req.http.x-plone-waf &&
        ((req.http.x-plone-form == "multipart/form-data" &&
          bodyaccess.rematch_req_body("(?im)^content-disposition\s*:(?:[^\r\n]|\r?\n[ \t])*name[ \t]*=[ \t]*\x22?__ac_password") != 0) ||
         (req.http.x-plone-form ~ "^(application/x-www-form-urlencoded|application/x-url-encoded)?$" &&
          bodyaccess.rematch_req_body("(?:^|&)__ac_password(?:(?:[:.]|%3[aA]|%2[eE])[^=&]*)?=") != 0))) {
        set req.http.x-plone-login = "1";
    }
    unset req.http.x-plone-form;
    unset req.http.x-plone-json;
    unset req.http.x-plone-api-keys;
    if (req.http.x-plone-waf ~ "^body-charset ") {
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    } elseif (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
}

# The rules for any body that Python parses as JSON: on the REST API, and
# application/json on any path (the login of plone.restapi, JWT).  Sets
# x-plone-waf, or returns a 415.
sub plone_block_junk_json_parse {
    # Protocol enforcement: the encoding of JSON (CWE-172).  Python reads
    # JSON in UTF-16 and UTF-32 too, by its first bytes, and in those the
    # rules don't find a name.  Browsers and Volto send UTF-8.
    if (bodyaccess.rematch_req_body("\A(?:\xfe\xff|\xff\xfe|\x00|[^\x00]\x00)") != 0) {
        set req.http.x-plone-waf = "body-charset attack-protocol CWE-172";
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }
    # Uncontrolled recursion (CWE-674): arrays or objects 100 or more levels
    # deep, as Python's json reads them: from the start of the body (or of a
    # line, for the field data of a multipart form), with keys, text,
    # numbers and closed arrays and objects before the next level ([[[[,
    # {"a":{"a":, [0,[0, [[],[[], or [{"a":0},[).  Brackets in a string
    # don't count.  Python reads JSON recursively: too deep a body gives a
    # server error in Plone, which neither plone.restapi nor PAS catches
    # (RecursionError, at about 1000 levels with Python 3.11 and 10000 with
    # 3.12 and 3.13).  Blocks in Volto, even in grids and columns, nest a
    # few levels.
    # The 100 levels are a chain.  A level that k levels more must follow
    # skips the closed arrays and objects at most k-1 deep (c1 to c98, a
    # named group each), and enters the next open one: one that deep can
    # hold the rest of the chain.  Possessive and anchored, so each
    # character is read a few times at most, and a page of Volto of 10 MB
    # stays below pcre2_match_limit.  Made with Python:
    #     a = r'(?<a>[^\[\]{}\x22]++|\x22(?:[^\x22\\]++|\\.)*+\x22)'
    #     c = [r'(?<c1>[\[{](?&a)*+[\]}])'] + [
    #         rf'(?<c{k}>[\[{{](?:(?&a)|(?&c{k-1}))*+[\]}}])' for k in range(2, 99)]
    #     chain = ''.join(rf'[\[{{](?:(?&a)|(?&c{k-2}))*+' for k in range(100, 2, -1))
    #     (r'(?:\A(?:\xef\xbb\xbf)?|\n)\s*+' + chain + r'[\[{](?&a)*+[\[{]'
    #      + '(?(DEFINE)' + a + ''.join(c) + ')')
    if (bodyaccess.rematch_req_body("(?:\A(?:\xef\xbb\xbf)?|\n)\s*+[\[{](?:(?&a)|(?&c98))*+[\[{](?:(?&a)|(?&c97))*+[\[{](?:(?&a)|(?&c96))*+[\[{](?:(?&a)|(?&c95))*+[\[{](?:(?&a)|(?&c94))*+[\[{](?:(?&a)|(?&c93))*+[\[{](?:(?&a)|(?&c92))*+[\[{](?:(?&a)|(?&c91))*+[\[{](?:(?&a)|(?&c90))*+[\[{](?:(?&a)|(?&c89))*+[\[{](?:(?&a)|(?&c88))*+[\[{](?:(?&a)|(?&c87))*+[\[{](?:(?&a)|(?&c86))*+[\[{](?:(?&a)|(?&c85))*+[\[{](?:(?&a)|(?&c84))*+[\[{](?:(?&a)|(?&c83))*+[\[{](?:(?&a)|(?&c82))*+[\[{](?:(?&a)|(?&c81))*+[\[{](?:(?&a)|(?&c80))*+[\[{](?:(?&a)|(?&c79))*+[\[{](?:(?&a)|(?&c78))*+[\[{](?:(?&a)|(?&c77))*+[\[{](?:(?&a)|(?&c76))*+[\[{](?:(?&a)|(?&c75))*+[\[{](?:(?&a)|(?&c74))*+[\[{](?:(?&a)|(?&c73))*+[\[{](?:(?&a)|(?&c72))*+[\[{](?:(?&a)|(?&c71))*+[\[{](?:(?&a)|(?&c70))*+[\[{](?:(?&a)|(?&c69))*+[\[{](?:(?&a)|(?&c68))*+[\[{](?:(?&a)|(?&c67))*+[\[{](?:(?&a)|(?&c66))*+[\[{](?:(?&a)|(?&c65))*+[\[{](?:(?&a)|(?&c64))*+[\[{](?:(?&a)|(?&c63))*+[\[{](?:(?&a)|(?&c62))*+[\[{](?:(?&a)|(?&c61))*+[\[{](?:(?&a)|(?&c60))*+[\[{](?:(?&a)|(?&c59))*+[\[{](?:(?&a)|(?&c58))*+[\[{](?:(?&a)|(?&c57))*+[\[{](?:(?&a)|(?&c56))*+[\[{](?:(?&a)|(?&c55))*+[\[{](?:(?&a)|(?&c54))*+[\[{](?:(?&a)|(?&c53))*+[\[{](?:(?&a)|(?&c52))*+[\[{](?:(?&a)|(?&c51))*+[\[{](?:(?&a)|(?&c50))*+[\[{](?:(?&a)|(?&c49))*+[\[{](?:(?&a)|(?&c48))*+[\[{](?:(?&a)|(?&c47))*+[\[{](?:(?&a)|(?&c46))*+[\[{](?:(?&a)|(?&c45))*+[\[{](?:(?&a)|(?&c44))*+[\[{](?:(?&a)|(?&c43))*+[\[{](?:(?&a)|(?&c42))*+[\[{](?:(?&a)|(?&c41))*+[\[{](?:(?&a)|(?&c40))*+[\[{](?:(?&a)|(?&c39))*+[\[{](?:(?&a)|(?&c38))*+[\[{](?:(?&a)|(?&c37))*+[\[{](?:(?&a)|(?&c36))*+[\[{](?:(?&a)|(?&c35))*+[\[{](?:(?&a)|(?&c34))*+[\[{](?:(?&a)|(?&c33))*+[\[{](?:(?&a)|(?&c32))*+[\[{](?:(?&a)|(?&c31))*+[\[{](?:(?&a)|(?&c30))*+[\[{](?:(?&a)|(?&c29))*+[\[{](?:(?&a)|(?&c28))*+[\[{](?:(?&a)|(?&c27))*+[\[{](?:(?&a)|(?&c26))*+[\[{](?:(?&a)|(?&c25))*+[\[{](?:(?&a)|(?&c24))*+[\[{](?:(?&a)|(?&c23))*+[\[{](?:(?&a)|(?&c22))*+[\[{](?:(?&a)|(?&c21))*+[\[{](?:(?&a)|(?&c20))*+[\[{](?:(?&a)|(?&c19))*+[\[{](?:(?&a)|(?&c18))*+[\[{](?:(?&a)|(?&c17))*+[\[{](?:(?&a)|(?&c16))*+[\[{](?:(?&a)|(?&c15))*+[\[{](?:(?&a)|(?&c14))*+[\[{](?:(?&a)|(?&c13))*+[\[{](?:(?&a)|(?&c12))*+[\[{](?:(?&a)|(?&c11))*+[\[{](?:(?&a)|(?&c10))*+[\[{](?:(?&a)|(?&c9))*+[\[{](?:(?&a)|(?&c8))*+[\[{](?:(?&a)|(?&c7))*+[\[{](?:(?&a)|(?&c6))*+[\[{](?:(?&a)|(?&c5))*+[\[{](?:(?&a)|(?&c4))*+[\[{](?:(?&a)|(?&c3))*+[\[{](?:(?&a)|(?&c2))*+[\[{](?:(?&a)|(?&c1))*+[\[{](?&a)*+[\[{](?(DEFINE)(?<a>[^\[\]{}\x22]++|\x22(?:[^\x22\\]++|\\.)*+\x22)(?<c1>[\[{](?&a)*+[\]}])(?<c2>[\[{](?:(?&a)|(?&c1))*+[\]}])(?<c3>[\[{](?:(?&a)|(?&c2))*+[\]}])(?<c4>[\[{](?:(?&a)|(?&c3))*+[\]}])(?<c5>[\[{](?:(?&a)|(?&c4))*+[\]}])(?<c6>[\[{](?:(?&a)|(?&c5))*+[\]}])(?<c7>[\[{](?:(?&a)|(?&c6))*+[\]}])(?<c8>[\[{](?:(?&a)|(?&c7))*+[\]}])(?<c9>[\[{](?:(?&a)|(?&c8))*+[\]}])(?<c10>[\[{](?:(?&a)|(?&c9))*+[\]}])(?<c11>[\[{](?:(?&a)|(?&c10))*+[\]}])(?<c12>[\[{](?:(?&a)|(?&c11))*+[\]}])(?<c13>[\[{](?:(?&a)|(?&c12))*+[\]}])(?<c14>[\[{](?:(?&a)|(?&c13))*+[\]}])(?<c15>[\[{](?:(?&a)|(?&c14))*+[\]}])(?<c16>[\[{](?:(?&a)|(?&c15))*+[\]}])(?<c17>[\[{](?:(?&a)|(?&c16))*+[\]}])(?<c18>[\[{](?:(?&a)|(?&c17))*+[\]}])(?<c19>[\[{](?:(?&a)|(?&c18))*+[\]}])(?<c20>[\[{](?:(?&a)|(?&c19))*+[\]}])(?<c21>[\[{](?:(?&a)|(?&c20))*+[\]}])(?<c22>[\[{](?:(?&a)|(?&c21))*+[\]}])(?<c23>[\[{](?:(?&a)|(?&c22))*+[\]}])(?<c24>[\[{](?:(?&a)|(?&c23))*+[\]}])(?<c25>[\[{](?:(?&a)|(?&c24))*+[\]}])(?<c26>[\[{](?:(?&a)|(?&c25))*+[\]}])(?<c27>[\[{](?:(?&a)|(?&c26))*+[\]}])(?<c28>[\[{](?:(?&a)|(?&c27))*+[\]}])(?<c29>[\[{](?:(?&a)|(?&c28))*+[\]}])(?<c30>[\[{](?:(?&a)|(?&c29))*+[\]}])(?<c31>[\[{](?:(?&a)|(?&c30))*+[\]}])(?<c32>[\[{](?:(?&a)|(?&c31))*+[\]}])(?<c33>[\[{](?:(?&a)|(?&c32))*+[\]}])(?<c34>[\[{](?:(?&a)|(?&c33))*+[\]}])(?<c35>[\[{](?:(?&a)|(?&c34))*+[\]}])(?<c36>[\[{](?:(?&a)|(?&c35))*+[\]}])(?<c37>[\[{](?:(?&a)|(?&c36))*+[\]}])(?<c38>[\[{](?:(?&a)|(?&c37))*+[\]}])(?<c39>[\[{](?:(?&a)|(?&c38))*+[\]}])(?<c40>[\[{](?:(?&a)|(?&c39))*+[\]}])(?<c41>[\[{](?:(?&a)|(?&c40))*+[\]}])(?<c42>[\[{](?:(?&a)|(?&c41))*+[\]}])(?<c43>[\[{](?:(?&a)|(?&c42))*+[\]}])(?<c44>[\[{](?:(?&a)|(?&c43))*+[\]}])(?<c45>[\[{](?:(?&a)|(?&c44))*+[\]}])(?<c46>[\[{](?:(?&a)|(?&c45))*+[\]}])(?<c47>[\[{](?:(?&a)|(?&c46))*+[\]}])(?<c48>[\[{](?:(?&a)|(?&c47))*+[\]}])(?<c49>[\[{](?:(?&a)|(?&c48))*+[\]}])(?<c50>[\[{](?:(?&a)|(?&c49))*+[\]}])(?<c51>[\[{](?:(?&a)|(?&c50))*+[\]}])(?<c52>[\[{](?:(?&a)|(?&c51))*+[\]}])(?<c53>[\[{](?:(?&a)|(?&c52))*+[\]}])(?<c54>[\[{](?:(?&a)|(?&c53))*+[\]}])(?<c55>[\[{](?:(?&a)|(?&c54))*+[\]}])(?<c56>[\[{](?:(?&a)|(?&c55))*+[\]}])(?<c57>[\[{](?:(?&a)|(?&c56))*+[\]}])(?<c58>[\[{](?:(?&a)|(?&c57))*+[\]}])(?<c59>[\[{](?:(?&a)|(?&c58))*+[\]}])(?<c60>[\[{](?:(?&a)|(?&c59))*+[\]}])(?<c61>[\[{](?:(?&a)|(?&c60))*+[\]}])(?<c62>[\[{](?:(?&a)|(?&c61))*+[\]}])(?<c63>[\[{](?:(?&a)|(?&c62))*+[\]}])(?<c64>[\[{](?:(?&a)|(?&c63))*+[\]}])(?<c65>[\[{](?:(?&a)|(?&c64))*+[\]}])(?<c66>[\[{](?:(?&a)|(?&c65))*+[\]}])(?<c67>[\[{](?:(?&a)|(?&c66))*+[\]}])(?<c68>[\[{](?:(?&a)|(?&c67))*+[\]}])(?<c69>[\[{](?:(?&a)|(?&c68))*+[\]}])(?<c70>[\[{](?:(?&a)|(?&c69))*+[\]}])(?<c71>[\[{](?:(?&a)|(?&c70))*+[\]}])(?<c72>[\[{](?:(?&a)|(?&c71))*+[\]}])(?<c73>[\[{](?:(?&a)|(?&c72))*+[\]}])(?<c74>[\[{](?:(?&a)|(?&c73))*+[\]}])(?<c75>[\[{](?:(?&a)|(?&c74))*+[\]}])(?<c76>[\[{](?:(?&a)|(?&c75))*+[\]}])(?<c77>[\[{](?:(?&a)|(?&c76))*+[\]}])(?<c78>[\[{](?:(?&a)|(?&c77))*+[\]}])(?<c79>[\[{](?:(?&a)|(?&c78))*+[\]}])(?<c80>[\[{](?:(?&a)|(?&c79))*+[\]}])(?<c81>[\[{](?:(?&a)|(?&c80))*+[\]}])(?<c82>[\[{](?:(?&a)|(?&c81))*+[\]}])(?<c83>[\[{](?:(?&a)|(?&c82))*+[\]}])(?<c84>[\[{](?:(?&a)|(?&c83))*+[\]}])(?<c85>[\[{](?:(?&a)|(?&c84))*+[\]}])(?<c86>[\[{](?:(?&a)|(?&c85))*+[\]}])(?<c87>[\[{](?:(?&a)|(?&c86))*+[\]}])(?<c88>[\[{](?:(?&a)|(?&c87))*+[\]}])(?<c89>[\[{](?:(?&a)|(?&c88))*+[\]}])(?<c90>[\[{](?:(?&a)|(?&c89))*+[\]}])(?<c91>[\[{](?:(?&a)|(?&c90))*+[\]}])(?<c92>[\[{](?:(?&a)|(?&c91))*+[\]}])(?<c93>[\[{](?:(?&a)|(?&c92))*+[\]}])(?<c94>[\[{](?:(?&a)|(?&c93))*+[\]}])(?<c95>[\[{](?:(?&a)|(?&c94))*+[\]}])(?<c96>[\[{](?:(?&a)|(?&c95))*+[\]}])(?<c97>[\[{](?:(?&a)|(?&c96))*+[\]}])(?<c98>[\[{](?:(?&a)|(?&c97))*+[\]}]))") != 0) {
        set req.http.x-plone-waf = "body-depth CWE-674 CAPEC-230";
    }
}

# The rules for JSON in a body of the REST API that plone_block_junk_body
# has read.  Sets x-plone-waf, or returns a 415.  Regular expressions on the
# raw body: a name may be anywhere in it, also more than once (Python keeps
# the last).
sub plone_block_junk_json {
    call plone_block_junk_json_parse;
    if (req.http.x-plone-waf) {
        return;
    }
    # The security filter of the catalog (CWE-639), as in a form:
    # {"query": [{"i": "allowedRolesAndUsers_range", ...}]} for
    # @querystring-search (Plone Security Hotfix 20261215).  Only where a
    # JSON string starts with the name: a quote with no backslash before it
    # (or an even number).  The name in the text of a page is no index.
    if (bodyaccess.rematch_req_body("(?i)(?<!\\)(?:\\\\)*+\x22allowedRolesAndUsers") != 0) {
        set req.http.x-plone-waf = "body-catalog CWE-639";
    }
    # URL encoding abuse (CWE-177), in the form of JSON: a letter, digit or _
    # as an escape (\u0061), which hides a name from the rule above.
    # JSON.stringify of Volto escapes only control characters, and other
    # JSON libraries no letters or digits.  An escaped backslash before it
    # (\\u0041, an editor writing about JSON) is text, no escape.
    elseif (bodyaccess.rematch_req_body("(?i)(?<!\\)(?:\\\\)*+\\u00(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") != 0) {
        set req.http.x-plone-waf = "body-encoded attack-protocol CWE-177";
    }
    # Input validation (CWE-20): Volto sends an object or an array to the
    # REST API; anything else gives a server error in plone.restapi.
    elseif (req.http.x-plone-api-keys &&
            bodyaccess.rematch_req_body("\A\s*+[\[{]") != 1) {
        set req.http.x-plone-waf = "api-body-json CWE-20";
    }
    # Mass assignment (CWE-915): the calls that a visitor makes and whose
    # body Volto fixes (plone_block_api_body) take an object with only its
    # keys, and only text, numbers, true, false or null as values (the form
    # block: any value).
    elseif (req.http.x-plone-api-keys == "login") {
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:login|password)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:login|password)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "reset-password") {
        # A body with a key changes or sets a password, without a mail: only
        # one without keys asks Plone to mail a link (ratelimit-mail).
        if (bodyaccess.rematch_req_body("\x22") == 1) {
            set req.http.x-plone-nomail = "1";
        }
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:new_password|old_password|reset_token)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:new_password|old_password|reset_token)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "email-notification") {
        # The contact form; captcha is the token of a contact form with
        # hCaptcha (@hcaptcha), which a site checks in Plone.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:captcha|from|message|name|subject)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:captcha|from|message|name|subject)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "login-oidc") {
        # Single sign-on (volto-authomatic): the query string the provider
        # sent back (qs), and the id of the session.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "login-authomatic") {
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:publicUrl|qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:publicUrl|qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "comments") {
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:text)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:text)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "submit-form") {
        # The form block: only the keys of volto-form-block at the top, as
        # collective.volto.formsupport also reads "from" and "subject" from
        # there for its mail.  Their values are arrays and objects (the
        # fields, the attachments, the captcha): any JSON, read with a
        # subroutine (v) for a value.  Not only for a visitor: Plone takes
        # a forged token for one, and lets it send the form.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:block_id|data|attachments|captcha)\x22\s*+:(?&v)(?:,\s*+\x22(?:block_id|data|attachments|captcha)\x22\s*+:(?&v))*+)?\}\s*+\z(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+))") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "validate-email-address") {
        # Mails a code to the address in "email" (collective.volto.otp).
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:email|uid)\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22(?:\s*+,\s*+\x22(?:email|uid)\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22)*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "captchaverify") {
        # eea.kitkat: the solution of the captcha.  It puts every key of
        # the body in the form of the request.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22solution\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+)?\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "connector-data") {
        # eea.api.dataconnector: the filters of a chart or table (form,
        # data_query), as volto-datablocks sends them; any JSON as their
        # value, read with a subroutine (v).
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:form|data_query)\x22\s*+:(?&v)(?:,\s*+\x22(?:form|data_query)\x22\s*+:(?&v))*+)?\}\s*+\z(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+))") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "remove-background") {
        # collective.imageeditor: the image as a data URL, nothing else.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22image\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+)?\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "bookmark") {
        # collective.bookmarks: what Classic UI (with created) and
        # volto-bookmarks (with queryparams) send; payload is any JSON.  Not
        # owner, which it takes from anyone: a bookmark in the list of
        # someone else, whose payload Classic UI shows as HTML.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:(?&k)(?:,\s*+(?&k))*+)?\}\s*+\z(?(DEFINE)(?<k>\x22(?:uid|group|queryparams)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null)\s*+|\x22created\x22\s*+:\s*+(?:-?[0-9][0-9.eE+-]*+|\x22(?:[^\x22\\]++|\\.)*+\x22|null)\s*+|\x22payload\x22\s*+:(?&v))(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+))") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "querystring-search-visitor" &&
              bodyaccess.rematch_req_body("\x22b_size\x22\s*+:\s*+(?!\x22?0*(?:[0-9]{1,3}|1000)\x22?\s*+[,}\]])") != 0 &&
              # Volto's image gallery without criteria asks for all the
              # children of its page so: that request exactly, with only the
              # gallery's criterion as its query.
              bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)\x22\s*+:\s*+(?:\x22[A-Za-z0-9_.-]*+\x22|[0-9]++)\s*+,\s*+)*+\x22query\x22\s*+:\s*+\[\s*+\{\s*+\x22i\x22\s*+:\s*+\x22path\x22\s*+,\s*+\x22o\x22\s*+:\s*+\x22plone\.app\.querystring\.operation\.string\.relativePath\x22\s*+,\s*+\x22v\x22\s*+:\s*+\x22\x22\s*+\}\s*+\](?:\s*+,\s*+\x22(?:metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)\x22\s*+:\s*+(?:\x22[A-Za-z0-9_.-]*+\x22|[0-9]++))*+\s*+\}\s*+\z") != 1) {
        # Resource exhaustion (CWE-770): at most 1000 items for a visitor, as
        # in the query string (plone_block_api_query): an integer from 0 to
        # 1000, not 1e5 or -1 (a server error).
        set req.http.x-plone-waf = "api-batch CWE-770 OAT-015";
    }
    # Virtual patches (CWE-20) for @querystring-search, see sort_on-text in
    # plone_block_junk; the same in the query of GET in
    # plone_block_api_query.  A key is a string right after { or , (in a
    # string a quote is escaped).
    # - sort_on-text: "sort_on" on a text index, also in a list
    #   (["sortable_title", "Title"]).  plone/Products.CMFPlone#4440.
    # - sort-param: a criterion on a sort parameter ("i": "sort-on",
    #   "sort_limit"), which the catalog gets as a record, not an index.
    #   The - may be a JSON escape (\u002d).
    # - querystring-query: a "query" that is no list of criteria ("x", 1,
    #   [1], ["x"], {"a": 1}, [{...}, 1]): a TypeError or ValueError.  Each
    #   item must be an object, read with subroutines: o for a criterion, v
    #   for any JSON value, p for a key and value with a comma after it.
    #   {}, [] and "" get a 400 from plone.restapi.  plone/plone.restapi#2116.
    # - querystring-value: a criterion value ("v") that the operation ("o",
    #   before or after it) can't use: unhashable in ZCatalog, and errors
    #   in the operations on dates and paths (plone/plone.app.querystring#224).
    #   An object, or a list with a list or object among its items, for the
    #   operations selection.*, string.is, string.isNot, string.contains,
    #   list.contains, reference.is and the four relative dates; a list or
    #   an object for string.relativePath; a list or an object with a key for
    #   string.path and string.absolutePath.  The other operations ignore
    #   the value or catch the error.  The . of an operation may be a JSON
    #   escape (\u002e).  Volto sends a string, a number or a list of
    #   strings.
    # The subroutines of these two take more stack for each criterion: with
    # about 200 criteria (Volto sends a few) bodyaccess gives an error
    # instead of an answer, and that counts as a match.
    if (!req.http.x-plone-waf && req.http.x-plone-api-keys ~ "^querystring-search") {
        if (bodyaccess.rematch_req_body("[{,]\s*+\x22sort_on\x22\s*+:\s*+(?:\[\s*+(?:(?:\x22(?:[^\x22\\]++|\\.)*+\x22|-?[0-9][0-9.eE+-]*+|true|false|null)\s*+,\s*+)*+)?\x22(?:Title|Description|SearchableText)\x22") != 0) {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (bodyaccess.rematch_req_body("[{,]\s*+\x22i\x22\s*+:\s*+\x22sort(?:[-_]|\\u002[dD])(?:on|order|limit)\x22") != 0) {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (bodyaccess.rematch_req_body("[{,]\s*+\x22query\x22\s*+:(?!\s*+\[\s*+(?:(?&o)(?:,(?&o))*+)?\])(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+)(?<o>\s*+\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\}\s*+)(?<p>\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v),))") != 0) {
            set req.http.x-plone-waf = "querystring-query CWE-20";
        } elseif (bodyaccess.rematch_req_body("[{,]\s*+\x22query\x22\s*+:\s*+\[(?:(?&o),)*?(?:\s*+\{(?=(?&p)*?\s*+\x22o\x22\s*+:\s*+\x22plone(?:\.|\\u002[eE])app(?:\.|\\u002[eE])querystring(?:\.|\\u002[eE])operation(?:\.|\\u002[eE])(?:selection(?:\.|\\u002[eE])(?:any|all|none|is)|string(?:\.|\\u002[eE])(?:is|isNot|contains)|list(?:\.|\\u002[eE])contains|reference(?:\.|\\u002[eE])is|date(?:\.|\\u002[eE])(?:lessThan|largerThan|before|after)RelativeDate)\x22\s*+(?:,|\}))(?=(?&p)*?\s*+\x22v\x22\s*+:\s*+(?:\{|\[\s*+(?:(?:\x22(?:[^\x22\\]++|\\.)*+\x22|-?[0-9][0-9.eE+-]*+|true|false|null)\s*+,\s*+)*+(?:\[|\{)))|\s*+\{(?=(?&p)*?\s*+\x22o\x22\s*+:\s*+\x22plone(?:\.|\\u002[eE])app(?:\.|\\u002[eE])querystring(?:\.|\\u002[eE])operation(?:\.|\\u002[eE])(?:string(?:\.|\\u002[eE])(?:path|absolutePath))\x22\s*+(?:,|\}))(?=(?&p)*?\s*+\x22v\x22\s*+:\s*+(?:\{\s*+\x22|\[))|\s*+\{(?=(?&p)*?\s*+\x22o\x22\s*+:\s*+\x22plone(?:\.|\\u002[eE])app(?:\.|\\u002[eE])querystring(?:\.|\\u002[eE])operation(?:\.|\\u002[eE])(?:string(?:\.|\\u002[eE])relativePath)\x22\s*+(?:,|\}))(?=(?&p)*?\s*+\x22v\x22\s*+:\s*+(?:\{|\[)))(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+)(?<o>\s*+\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\}\s*+)(?<p>\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v),))") != 0) {
            set req.http.x-plone-waf = "querystring-value CWE-20";
        }
    }
    # search-length (see plone_block_junk): a criterion SearchableText
    # with more than 500 characters.  A JSON escape (\u00e9) and a UTF-8
    # character count as one.
    if (!req.http.x-plone-waf && req.http.x-plone-api-keys ~ "^querystring-search" &&
        (bodyaccess.rematch_req_body("\x22i\x22\s*+:\s*+\x22SearchableText\x22[^{}]*?\x22v\x22\s*+:\s*+\x22(?>(?&c)){501}(?(DEFINE)(?<c>(?>[\xc0-\xff][\x80-\xbf]*+|\\u[0-9a-fA-F]{4}|\\[^u]|[^\x22\\])))") != 0)) {
        set req.http.x-plone-waf = "search-length CWE-20";
    }
    # A full-text search in a query of @querystring-search, which Volto's
    # search block sends: for ratelimit-search.
    if (req.http.x-plone-api-keys == "querystring-search-visitor" &&
        bodyaccess.rematch_req_body("\x22i\x22\s*+:\s*+\x22SearchableText\x22") == 1) {
        set req.http.x-plone-fts = "1";
    }
}

# The REST API of Plone (plone.restapi), on a Volto and a Classic UI site.
# For the endpoints that Volto and the supported add-ons use: only the
# methods, the query and the body that they send, and without a token or
# login cookie only what a visitor uses.  What happens to every other
# endpoint is the policy of the site, set in its own vcl_init:
#
#     sub vcl_init {
#         var.global_set("plone_waf_policy", "strict");
#     }
#
#     basic     (default) endpoints of the site itself and of other add-ons
#               go to Plone, whose permissions decide.  The rules that are not
#               about one endpoint still apply (CSRF, attacks in the query
#               and the body, the rate limits).
#     strict    a positive security model: a 404, unless the endpoint is in
#               the allow list (below).
#
# Any other value is strict, so that a typing error opens nothing.  Views of
# Classic UI (/@@my-view, /my-view) are open with both: without @@ Varnish
# can't tell a view from a page.  Except two views of add-ons that are blocked
# by name (plone_block_junk_path): metrics of collective.prometheus, with
# strict also below a page, and captcha-verify of eea.kitkat.
#
# The endpoints and methods of Volto are recorded from Volto 19 and
# Plone 6.2: tests/record/volto_calls.md.  Also @inherit of plone.restapi,
# which Volto only uses as an expander (?expand=inherit) but add-ons call
# (volto-eea-website-theme, volto-footer), and those of the form block
# (volto-form-block with collective.volto.formsupport): on a site without
# it, Plone answers them with a 404.
#
# An API request, as plone.rest sees it: /++api++ in the path, or JSON in
# Accept.  Its endpoint is the first name in the path with one @ (@search,
# @controlpanels/mail); @@ is a view.  Without one, the content itself, in
# /++api++ only: Classic UI asks JSON of its own views and pages.
#
# With the policy strict, a site with an add-on that has endpoints of its own,
# or with another client of the API, allows them by name in the allow list.
# With basic, such a line can still limit an endpoint:
#
#     ^api:@tus-upload$ -> allow
#
# That allows every method; with methods after "allow:" only those (and
# OPTIONS, and HEAD with GET), others get a 405:
#
#     ^api:@tus-upload$ -> allow:POST,PATCH,HEAD
#
# "allow" also takes requests without a token, as a login endpoint needs.
# An endpoint for editors only takes "allow-token", also with methods: a
# request without a token or login cookie gets a 401, as for Volto's
# endpoints (OPTIONS excepted, the preflight of CORS has no token):
#
#     ^api:@tus-upload$ -> allow-token:POST,PATCH,HEAD
#
# This keeps requests from Plone that it would refuse; its permissions still
# decide.  The token is not checked, only that there is one: a forged one
# gets past the anonymous rule, and Plone refuses it.
sub plone_block_api {
    # Interpretation conflict (CWE-436): plone.rest registers each service as
    # a view named after its method, media type and endpoint
    # (GET_application_json_@search, POST_application_json_ for content),
    # which Zope also publishes by that name: with @@, ++view++, without
    # either, or in :method.  Then the rules below see no endpoint.  Volto
    # and Classic UI never call a service so.  The name starts a segment or
    # a value (a file OUTPUT_text_2024.pdf is no service), and not in what a
    # visitor searches for.  In :action of a form: plone_block_junk_body.
    # The copy without SearchableText only for a URL with such a name
    # anywhere: it doesn't fit in workspace_client for the longest URLs.
    if (req.url ~ "(GET|POST|PUT|PATCH|DELETE|OPTIONS)_(application|text|multipart|\*)_" &&
        regsuball(req.url, "(?i)([?&]SearchableText(?::[a-z][-a-z0-9_]*)*=)[^&]*", "\1") ~
        "(?:(?<![A-Za-z0-9_])|(?<=%40|%2[bBdDfF]|%3[dD]))(GET|POST|PUT|PATCH|DELETE|OPTIONS)_(application|text|multipart|\*)_[a-z0-9.+*-]*_") {
        set req.http.x-plone-waf = "api-service attack-protocol CWE-436";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }
    if (req.http.x-plone-path !~ "/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|$)" &&
        req.http.Accept !~ "(?i)application/json") {
        return;
    }
    # Cross-site request forgery (CSRF, CWE-352): a change through the API
    # with the login cookie of Classic UI (__ac), which Plone accepts there
    # without a CSRF token, sent by a browser from another site or from
    # another subdomain of this one (Sec-Fetch-Site, set by the browser).
    # SameSite=Lax keeps the cookie from other sites, and a body of JSON
    # needs CORS (plone_block_api_body), but another subdomain is the same
    # site for the cookie, and JSON in Accept with a text/plain body needs
    # no CORS.  For every API request, also a content path without ++api++
    # and an endpoint in the allow list.  Volto sends a token and its
    # requests are same-origin; a request without Sec-Fetch-Site (no
    # browser) passes.
    if (req.method !~ "^(GET|HEAD|OPTIONS)$" &&
        !req.http.Authorization &&
        req.http.Cookie ~ "(^|;\s*)__ac(_[a-z]+)?=" &&
        req.http.Sec-Fetch-Site ~ "^(cross-site|same-site)$") {
        set req.http.x-plone-waf = "api-csrf CWE-352 CAPEC-62";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    if (req.http.x-plone-path ~ "/(@|%40)(?!@|%40)") {
        set req.http.x-plone-api = regsub(req.http.x-plone-path,
            "^.*?/(?:@|%40)(?!@|%40)([^/]*).*$", "@\1");
    } elseif (req.http.x-plone-path ~ "/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|$)" &&
              req.http.x-plone-path !~ "/(@|%40){2}") {
        set req.http.x-plone-api = "content";
    } else {
        return;
    }
    # In the allow list: every method, or those after "allow:"
    # (allow:POST,PATCH,HEAD).  OPTIONS is always open, HEAD also with GET.
    # "allow-token" the same, with a token or login cookie only.  The
    # methods as "allow-token METHOD ,list," for a regular expression with
    # a backreference, as a regular expression in VCL is a constant.
    set req.http.x-plone-allow = plone_allow.get("api:" + req.http.x-plone-api);
    if (req.http.x-plone-allow ~ "^allow(-token)?(:|$)") {
        if (req.http.x-plone-allow ~ ":") {
            set req.http.x-plone-allow = regsub(req.http.x-plone-allow, "^([^:]*):(.*)$", "\1 " + req.method + " ,\2,");
            if (req.http.x-plone-allow !~ "^[^ ]+ (?:OPTIONS |HEAD .*,GET,|([A-Z]+) .*,\1,)") {
                set req.http.x-plone-waf = "api-method attack-generic CWE-749";
                unset req.http.x-plone-allow;
                unset req.http.x-plone-api;
                call plone_waf_log;
                return (synth(405, "Method Not Allowed"));
            }
        }
        # Missing authentication (CWE-306), as for Volto's endpoints below.
        if (req.http.x-plone-allow ~ "^allow-token" &&
            req.method != "OPTIONS" &&
            !req.http.Authorization &&
            req.http.Cookie !~ "(^|;\s*)(__ac(_[a-z]+)?|auth_token)=") {
            set req.http.x-plone-waf = "api-anonymous CWE-306 OAT-014";
            unset req.http.x-plone-allow;
            unset req.http.x-plone-api;
            call plone_waf_log;
            return (synth(401, "Unauthorized"));
        }
        set req.http.x-plone-waf = "allowed";
        unset req.http.x-plone-allow;
        call plone_waf_log;
        unset req.http.x-plone-api;
        return;
    }
    unset req.http.x-plone-allow;
    # The policy basic: a path without @ is content, or a service of the site
    # without @ in its name (/++api++/my-service).  Varnish can't tell them
    # apart, so not the method, the names in the query and the body are
    # checked, only the values in the query that give a server error, and the
    # batch of a visitor.
    if (req.http.x-plone-api == "content" &&
        var.global_get("plone_waf_policy") ~ "(?i)^(basic)?$") {
        set req.http.x-plone-api = req.method + " content-basic";
        call plone_block_api_anonymous;
        call plone_block_api_query;
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        return;
    }
    # Forced browsing (CWE-425): an endpoint that neither Volto nor a
    # supported add-on uses.
    # Those of the ZMI and Plone's tools in the API (@system, @database,
    # @transactions) are used by Volto's control panels.  The form block:
    # @submit-form, @validate-email-address (collective.volto.otp) and the
    # stored data (@form-data, @form-data-export, @form-data-clear).
    # @hcaptcha: a site's own service with the public key of hCaptcha (from
    # the settings of plone.formwidget.hcaptcha), for a contact form with a
    # captcha, which sends its token along to @email-notification (captcha).
    # @inherit: plone.restapi, the behaviors that a page inherits from the
    # nearest page above it that has them (GET, also for a visitor).
    # Single sign-on in Volto (volto-authomatic): @login-oidc and
    # @logout-oidc of pas.plugins.oidc, @login-authomatic of
    # pas.plugins.authomatic, with the provider after them
    # (@login-oidc/keycloak).  A visitor gets the URL of the provider with a
    # GET, and logs in with a POST of what the provider sent back.
    # collective.taxonomy: @taxonomy and @taxonomySchema, for its control
    # panel in Volto (volto-taxonomy), with a token only.
    # collective.glossary: @glossary_terms and @tooltip_terms, the terms
    # that volto-slate-glossary shows as tooltips, GET, also for a visitor.
    # RedTurtle's site settings that Volto shows on every page (also
    # design-comuni-plone-theme): @dropdown-menu, @secondary-menu,
    # @social-links and @subfooter of collective.volto.*, GET, also for a
    # visitor.  collective.bookmarks: @bookmarks (the list) and @bookmark
    # (GET, create with PUT or POST, DELETE), from Classic UI (login
    # cookie) and volto-bookmarks (token); not for a visitor.
    # collective.bbcodesnippets: @bbcodesnippets_enabled, the snippets for
    # its menu in TinyMCE in Classic UI, GET, not for a visitor.
    # collective.imageeditor (volto-image-editor): @image-editor-settings
    # (GET) and @remove-background (POST of an image), not for a visitor.
    # The add-ons of the EEA, as their Volto add-ons call them.  For a
    # visitor too: @connector-data (POST, the data of charts and tables,
    # eea.api.dataconnector), @visualization (eea.plotly), @banner
    # (eea.banner), @captchakey and @captchaverify (POST, the captcha of
    # the helpdesk form, eea.kitkat), @header-settings and @genai-settings
    # (public settings, on every page), and @eea.versions (newer versions
    # of a page).  For editors: @image-metadata,
    # @image-metadata-regenerate and @image-alt (POST, eea.genai.summary),
    # @plotly_settings, @zotero, @geolocation and @geodata, and
    # @workflow.progress.  For the Manager: @redirects (GET, POST,
    # DELETE), @redirects-import (POST of a CSV file) and
    # @redirects-statistics of eea.api.redirector.
    if (req.http.x-plone-api !~ "^(content|@(actions|addons|aliases|banner|bbcodesnippets_enabled|blocks-schema|blocktypes|bookmark|bookmarks|breadcrumbs|captchakey|captchaverify|comments|connector-data|content-rules|contextnavigation|controlpanels|copy|database|dropdown-menu|eea\.versions|email-notification|form-data|form-data-clear|form-data-export|genai-settings|geodata|geolocation|glossary_terms|groups|hcaptcha|header-settings|history|image-alt|image-editor-settings|image-metadata|image-metadata-regenerate|inherit|linkintegrity|lock|login|login-authomatic|login-oidc|login-renew|logout|logout-oidc|move|navigation|navroot|plotly_settings|querystring|querystring-search|redirects|redirects-import|redirects-statistics|relations|remove-background|roles|search|secondary-menu|sharing|site|social-links|sources|subfooter|submit-form|system|taxonomy|taxonomySchema|tooltip_terms|transactions|translation-locator|translations|types|upgrade|users|userschema|validate-email-address|visualization|vocabularies|workflow|workflow\.progress|workingcopy|zotero))$") {
        # With the policy basic, Plone answers it.
        if (req.http.x-plone-api ~ "^@" &&
            var.global_get("plone_waf_policy") ~ "(?i)^(basic)?$") {
            unset req.http.x-plone-api;
            return;
        }
        set req.http.x-plone-waf = "api-endpoint CWE-425 CAPEC-87 OAT-014";
        unset req.http.x-plone-api;
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }
    # Method enforcement (allowlist of methods per endpoint, CWE-749).
    # HEAD is a GET; OPTIONS is the preflight of CORS, for every endpoint.
    set req.http.x-plone-api = regsub(req.method, "^HEAD$", "GET") + " " + req.http.x-plone-api;
    if (req.http.x-plone-api !~ "^(OPTIONS .*|GET (content|@(actions|addons|aliases|banner|bbcodesnippets_enabled|blocks-schema|blocktypes|bookmark|bookmarks|breadcrumbs|captchakey|comments|content-rules|contextnavigation|controlpanels|database|dropdown-menu|eea\.versions|form-data|form-data-export|genai-settings|geodata|geolocation|glossary_terms|groups|hcaptcha|header-settings|history|image-editor-settings|inherit|linkintegrity|login|login-authomatic|login-oidc|logout-oidc|navigation|navroot|plotly_settings|querystring|querystring-search|redirects|redirects-statistics|relations|roles|search|secondary-menu|sharing|site|social-links|sources|subfooter|system|taxonomy|taxonomySchema|tooltip_terms|transactions|translation-locator|types|upgrade|users|userschema|visualization|vocabularies|workflow|workflow\.progress|zotero))|POST (content|@(addons|aliases|bookmark|captchaverify|comments|connector-data|content-rules|controlpanels|copy|email-notification|groups|image-alt|image-metadata|image-metadata-regenerate|lock|login|login-authomatic|login-oidc|login-renew|logout|move|querystring-search|redirects|redirects-import|relations|remove-background|sharing|submit-form|taxonomy|translations|upgrade|users|validate-email-address|workflow|workingcopy))|PATCH (content|@(comments|content-rules|controlpanels|groups|history|taxonomy|transactions|types|users|workingcopy))|PUT @(bookmark|types)|DELETE (content|@(aliases|bookmark|comments|content-rules|controlpanels|form-data-clear|groups|lock|redirects|relations|taxonomy|translations|users|workingcopy)))$") {
        set req.http.x-plone-waf = "api-method attack-generic CWE-749";
        unset req.http.x-plone-api;
        call plone_waf_log;
        return (synth(405, "Method Not Allowed"));
    }
    # Missing authentication (CWE-306), attack surface reduction: what a
    # visitor sends without logging in.  Everything else needs a token
    # (Authorization, or the auth_token cookie of Volto) or the login cookie
    # of Classic UI.
    call plone_block_api_anonymous;
    if (req.http.x-plone-anonymous &&
        req.http.x-plone-api !~ "^(OPTIONS .*|GET (content|@(actions|banner|breadcrumbs|captchakey|comments|contextnavigation|dropdown-menu|eea\.versions|genai-settings|glossary_terms|hcaptcha|header-settings|inherit|login|login-authomatic|login-oidc|logout-oidc|navigation|navroot|querystring|querystring-search|search|secondary-menu|site|social-links|subfooter|tooltip_terms|userschema|visualization|vocabularies))|POST @(captchaverify|comments|connector-data|email-notification|login|login-authomatic|login-oidc|querystring-search|submit-form|users|validate-email-address))$") {
        set req.http.x-plone-waf = "api-anonymous CWE-306 OAT-014";
        unset req.http.x-plone-api;
        call plone_waf_log;
        return (synth(401, "Unauthorized"));
    }
    call plone_block_api_query;
    call plone_block_api_body;
    unset req.http.x-plone-api;
    unset req.http.x-plone-anonymous;
}

# Sets x-plone-anonymous for a request without a token or login cookie.
sub plone_block_api_anonymous {
    unset req.http.x-plone-anonymous;
    if (!req.http.Authorization &&
        req.http.Cookie !~ "(^|;\s*)(__ac(_[a-z]+)?|auth_token)=") {
        set req.http.x-plone-anonymous = "1";
    }
}

# The query string of a call of plone_block_api (input validation, CWE-20):
# for each endpoint the names of the parameters that Volto sends, from its
# source and the recording.  Not for @search, @vocabularies, @sources,
# @sharing and @groups: Volto puts what a visitor or editor types in their
# query string without encoding it, so "tom & jerry" in the search box sends
# a parameter " jerry*"; and @search takes the name of any index, as Volto's
# search page passes on the query string of its own URL.  Then the values of the
# parameters that Plone reads as a number, a choice or a name.
sub plone_block_api_query {
    # Not the preflight of CORS (OPTIONS), which a browser sends to the URL of
    # the request, query string included: plone.rest answers it without the
    # service.
    if (req.url !~ "\?" || req.method == "OPTIONS") {
        return;
    }
    # "&name=value&name2" for the rules below: a name is each "&" with what
    # follows, up to "=", "&" or the end.
    # A : URL encoded in a name is a : for Zope, and for the rules below
    # (b_size%3Aint is b_size:int): plone.restapi writes the links of its
    # batching so (Python's urlencode), metadata_fields%3Alist=x for
    # metadata_fields:list=x.  The first %3A of each name per pass, as long
    # as no other encoded character comes before it; what is left gets the
    # 400 below.  In one set: each set copies the query string to the
    # workspace once more, 8 kB for the longest URL (url-length).
    set req.http.x-plone-query = regsuball(regsuball(regsuball(
        regsub(req.url, "^[^?]*\?", "&"),
        "(?i)(&[^&=%]*)%3a", "\1:"),
        "(?i)(&[^&=%]*)%3a", "\1:"),
        "(?i)(&[^&=%]*)%3a", "\1:");
    if (req.http.x-plone-query ~ "(?i)&[^&=]*%(3[0-9a]|[46][1-9a-f]|[57][0-9a]|5f|2[de])") {
        # A letter, digit, _, ., : or - URL encoded in a name, which would
        # hide it from the rules below (b%5Fsize).  Browsers and Volto never
        # encode them; a : that is still encoded is in a name with more than
        # three, or after another encoded character.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-api ~ " @querystring-search$" &&
              req.http.x-plone-query ~ "(?i)&query=[^&]*%25[0-9a-f]{2}") {
        # Encoding abuse (CWE-174): plone.restapi decodes the query of GET
        # @querystring-search once more than Zope, so %2561 is a letter that
        # the rules don't see (%2561llowedRolesAndUsers, a b_size in
        # %2522).  Volto never encodes it twice; a % that a visitor types
        # and two hex digits (100%41) change in Plone anyway.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-query ~ "&(b_size|fullobjects)[:.]") {
        # A converter or record of Zope (b_size:int=100000,
        # fullobjects.x:record=1), which the rules on the values below don't
        # expect (b_start:int has a rule of its own, in
        # plone_block_junk).  Volto never sends one to the API.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-query ~ "&b_size(=|&|$).*&b_size(=|&|$)") {
        # b_size twice: a list, and a server error in Plone.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-api ~ " content-basic$") {
        # The policy basic: any name, for a service of the site itself.
    } elseif (req.http.x-plone-api ~ "^GET (content|@history)$") {
        if (req.http.x-plone-query ~ "&(?!(b_size|b_start|fullobjects|expand(\.[A-Za-z_]+\.[A-Za-z_]+)?)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @(search|vocabularies|sources|sharing|groups)$") {
    } elseif (req.http.x-plone-api ~ "^GET @navigation$") {
        if (req.http.x-plone-query ~ "&(?!expand\.navigation\.depth(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @contextnavigation$") {
        if (req.http.x-plone-query ~ "&(?!expand\.contextnavigation\.[A-Za-z_]+(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @(comments|aliases)$") {
        if (req.http.x-plone-query ~ "&(?!(b_size|b_start|q|manual|datetime|start|end)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @users$") {
        if (req.http.x-plone-query ~ "&(?!(query|search|limit|groups-filter:list)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @relations$") {
        if (req.http.x-plone-query ~ "&(?!(relation|onlyBroken|source|target|query_source|query_target)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @(translation-locator|linkintegrity|blocktypes|querystring-search)$") {
        if (req.http.x-plone-query ~ "&(?!(target_language|uids|path|query)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @form-data(-export)?$") {
        if (req.http.x-plone-query ~ "&(?!block_id(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @login-authomatic$") {
        # The public URL of the site, which pas.plugins.authomatic sends the
        # provider back to; once, as for b_size.
        if (req.http.x-plone-query ~ "&(?!publicUrl(=|&|$))[^&]" ||
            req.http.x-plone-query ~ "&publicUrl(=|&|$).*&publicUrl(=|&|$)") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @banner$") {
        # eea.banner: development, from a development build of Volto.
        if (req.http.x-plone-query ~ "&(?!development(=|&|$))[^&]" ||
            req.http.x-plone-query ~ "&development(=|&|$).*&development(=|&|$)" ||
            req.http.x-plone-query ~ "&development=(?!(true|false|1|0)?(&|$))") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @redirects(-statistics)?$") {
        # eea.api.redirector: what is typed in the search box (q, not
        # encoded, as for @aliases), the batch, and where to search.
        if ((req.http.x-plone-api ~ " @redirects$" &&
             req.http.x-plone-query ~ "&(?!(q|b_size|b_start|search_scope)(=|&|$))[^&]") ||
            (req.http.x-plone-api ~ " @redirects-statistics$" &&
             req.http.x-plone-query ~ "&(?!q(=|&|$))[^&]") ||
            req.http.x-plone-query ~ "&search_scope=(?!(old_url|new_url|both)(&|$))") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @bookmarks?$") {
        # collective.bookmarks: the group, and the page (uid) of one
        # bookmark; each once, as a list is a server error.  Not owner:
        # collective.bookmarks takes it from anyone, also from a user who
        # is logged in, and so shows the bookmarks of someone else.
        if (req.http.x-plone-query ~ "&(?!(group|uid)(=|&|$))[^&]" ||
            (req.http.x-plone-api ~ " @bookmarks$" && req.http.x-plone-query ~ "&uid(=|&|$)") ||
            req.http.x-plone-query ~ "&group(=|&|$).*&group(=|&|$)" ||
            req.http.x-plone-query ~ "&uid(=|&|$).*&uid(=|&|$)") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @inherit$") {
        # Only the names of the behaviors, separated by commas, once:
        # plone.restapi splits the value at the commas, and the parameter
        # twice is a list for Zope, a server error.
        if (req.http.x-plone-query ~ "&(?!expand\.inherit\.behaviors(=|&|$))[^&]" ||
            req.http.x-plone-query ~ "&expand\.inherit\.behaviors(=|&|$).*&expand\.inherit\.behaviors(=|&|$)" ||
            req.http.x-plone-query ~ "&expand\.inherit\.behaviors=(?!([A-Za-z0-9_.-]+((,|%2[cC])[A-Za-z0-9_.-]+)*)?(&|$))") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-query ~ "&[^&]") {
        # The others have no parameters, and so has every POST, PUT, PATCH
        # and DELETE.
        set req.http.x-plone-waf = "api-query CWE-20";
    }
    # The values that Plone reads as a number, a choice, a flag, names or UIDs.
    if (req.http.x-plone-waf) {
    } elseif (req.http.x-plone-query ~ "&b_size=(?!(-?[0-9]{1,12})?(&|$))" ||
              # -1, all, only for @vocabularies and @sources, as Volto sends
              # it; elsewhere a server error in Plone (@search).
              (req.http.x-plone-query ~ "&b_size=-" &&
               req.http.x-plone-api !~ " @(vocabularies|sources)$") ||
              req.http.x-plone-query ~ "&(b_start|limit|sort_limit|path\.depth|expand\.navigation\.depth|expand\.contextnavigation\.(bottom|top)Level)=(?![0-9]{1,9}(&|$))" ||
              req.http.x-plone-query ~ "&sort_order=(?!(ascending|descending|reverse)(&|$))" ||
              req.http.x-plone-query ~ "&(fullobjects|show_inactive|use_site_search_settings|onlyBroken|expand\.contextnavigation\.includeTop)=(?!(true|false|1|0)?(&|$))" ||
              req.http.x-plone-query ~ "&metadata_fields(:list)?=(?![A-Za-z0-9_]+(&|$))" ||
              req.http.x-plone-query ~ "&uids(:list)?=(?![0-9a-f]{32}(&|$))" ||
              req.http.x-plone-query ~ "&expand=(?![A-Za-z0-9_-]+(%2[cC][A-Za-z0-9_-]+|,[A-Za-z0-9_-]+)*(&|$))") {
        set req.http.x-plone-waf = "api-query CWE-20";
    }
    # Resource exhaustion (CWE-770): for a visitor, at most 1000 items at a
    # time, and no full objects in a search (Volto sends 25 or 50 to them,
    # and fullobjects only in listings, through @querystring-search).
    elseif (req.http.x-plone-anonymous &&
            (req.http.x-plone-query ~ "&b_size=0*([1-9][0-9]{4,}|[2-9][0-9]{3}|1(?!000(&|$))[0-9]{3})" ||
             # In the JSON of the query of GET @querystring-search, which
             # plone.restapi uses as the body: 0 to 1000 only.
             (req.http.x-plone-api ~ " @querystring-search$" &&
              req.http.x-plone-query ~ "(?i)&query=[^&]*b_size(?<=%22b_size|\x22b_size)(%22|\x22)(?:%20|\+|%09|%0a|%0d)*+(%3a|:)(?:%20|\+|%09|%0a|%0d)*+(?!(%22|\x22)?0*([0-9]{1,3}|1000)(%22|\x22)?(?:%20|\+|%09|%0a|%0d)*+(%2c|,|%7d|\}))" &&
              # Volto's image gallery without criteria asks for all the
              # children of its page so: that request exactly, with only the
              # gallery's criterion as its query.
              req.http.x-plone-query !~ "(?i)&query=%7b(%22(metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)%22%3a(%22[a-z0-9_.-]*%22|[0-9]+)%2c)*%22query%22%3a%5b%7b%22i%22%3a%22path%22%2c%22o%22%3a%22plone\.app\.querystring\.operation\.string\.relativePath%22%2c%22v%22%3a%22%22%7d%5d(%2c%22(metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)%22%3a(%22[a-z0-9_.-]*%22|[0-9]+))*%7d(&|$)") ||
             (req.http.x-plone-api ~ " @search$" && req.http.x-plone-query ~ "&fullobjects(=|&|$)"))) {
        set req.http.x-plone-waf = "api-batch CWE-770 OAT-015";
    }
    # The virtual patches of plone_block_junk_json for the body of
    # @querystring-search (sort_on-text, sort-param, querystring-query,
    # querystring-value), in the JSON of its query for GET, which Volto
    # encodes with encodeURIComponent: each quote, bracket, brace, comma,
    # colon and space either encoded or not.  Without the subroutines of the
    # body: in the URL they take more than pcre2_match_limit (10000 by
    # default) for 30 criteria, and Varnish answers a 503.  So the first
    # item of the query only, and any criterion value that is an object,
    # or a list with a list or object among its items, whatever the
    # operation.
    if (!req.http.x-plone-waf && req.http.x-plone-api ~ "^GET @querystring-search$" &&
        req.http.x-plone-query ~ "&query=") {
        if (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)sort_on(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:(?:%5[bB]|\[)(?:%20|\+|%09|%0[aAdD])*+(?:(?:(?:%22|\x22)(?:[^%\x22\\&]|%(?!22|5[cC])[0-9a-fA-F]{2}|(?:%5[cC]|\\)(?:%[0-9a-fA-F]{2}|[^%&]))*+(?:%22|\x22)|-?[0-9](?:[0-9.eE+-]|%2[bB])*+|true|false|null)(?:%20|\+|%09|%0[aAdD])*+(?:%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+)*+)?(?:%22|\x22)(?:Title|Description|SearchableText)(?:%22|\x22)") {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)i(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)sort(?:[-_]|%2[dD])(?:on|order|limit)(?:%22|\x22)") {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)query(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?!(?:%5[bB]|\[)(?:%20|\+|%09|%0[aAdD])*+(?:%7[bB]|\{|%5[dD]|\]))") {
            set req.http.x-plone-waf = "querystring-query CWE-20";
        } elseif (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)v(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:%7[bB]|\{|(?:%5[bB]|\[)(?:%20|\+|%09|%0[aAdD])*+(?:(?:(?:%22|\x22)(?:[^%\x22\\&]|%(?!22|5[cC])[0-9a-fA-F]{2}|(?:%5[cC]|\\)(?:%[0-9a-fA-F]{2}|[^%&]))*+(?:%22|\x22)|-?[0-9](?:[0-9.eE+-]|%2[bB])*+|true|false|null)(?:%20|\+|%09|%0[aAdD])*+(?:%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+)*+(?:%5[bB]|\[|%7[bB]|\{))") {
            set req.http.x-plone-waf = "querystring-value CWE-20";
        }
    }
    unset req.http.x-plone-query;
    if (req.http.x-plone-waf) {
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
}

# The body of a call of plone_block_api, from its headers: JSON, or a CSV
# file for @aliases and @redirects-import (protocol enforcement: Zope reads
# a form, plone.restapi reads JSON, CWE-436), and its size (CWE-770).
# Editors upload in content, users (portrait), the control panels (site
# logo), types, aliases and redirects; a taxonomy comes with all its terms
# and translations (@taxonomy), and an image with its background to remove
# (@remove-background) or to describe (@image-metadata): there the body
# limit of plone_block_junk_body, and so in a copy or move of many
# items (a path each).  A form of the form block too, also from a visitor:
# its attachments come as base64.  Everything else, and anything else a
# visitor sends, is at most 64 KB.
# The JSON keys of the calls that a visitor makes and whose body Volto fixes
# are checked in plone_block_junk_json (x-plone-api-keys).
sub plone_block_api_body {
    unset req.http.x-plone-api-keys;
    if (req.method !~ "^(POST|PUT|PATCH|DELETE)$") {
        return;
    }
    if (!req.http.Transfer-Encoding && std.integer(req.http.Content-Length, 0) == 0) {
        # Volto sends a body with every PATCH and PUT but one; without it
        # plone.restapi reads nothing as JSON and gives a server error.
        if (req.http.x-plone-api ~ "^(PATCH|PUT) " && req.http.x-plone-api !~ " @workingcopy$") {
            set req.http.x-plone-waf = "api-body-json CWE-20";
            unset req.http.x-plone-api;
            unset req.http.x-plone-anonymous;
            call plone_waf_log;
            return (synth(400, "Bad Request"));
        }
        return;
    }
    if (req.http.Content-Type !~ "(?i)^\s*application/json\s*(;|$)" &&
        !(req.http.x-plone-api ~ " @(aliases|redirects-import)$" &&
          req.http.Content-Type ~ "(?i)^\s*multipart/form-data\s*(;|$)")) {
        set req.http.x-plone-waf = "api-content-type attack-protocol CWE-436";
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }
    if (req.http.x-plone-api !~ "^POST @submit-form$" &&
        (req.http.x-plone-anonymous ||
         req.http.x-plone-api !~ "^(POST|PATCH) (content|@(users|controlpanels|aliases|taxonomy))$|^POST @(copy|move|remove-background|image-metadata|image-metadata-regenerate|redirects-import)$|^(PUT|PATCH) @types$") &&
        (std.integer(req.http.Content-Length, 0) > 65536 ||
         (req.http.Transfer-Encoding && !std.cache_req_body(64KB)))) {
        set req.http.x-plone-waf = "api-body-size attack-protocol CWE-770";
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        call plone_waf_log;
        return (synth(413, "Content Too Large"));
    }
    if (req.http.x-plone-api ~ "^POST @login$") {
        set req.http.x-plone-api-keys = "login";
    } elseif (req.http.x-plone-api ~ "^POST @users$" &&
              req.http.x-plone-path ~ "(?i)/reset-password/*+$") {
        set req.http.x-plone-api-keys = "reset-password";
    } elseif (req.http.x-plone-api ~ "^POST @email-notification$") {
        set req.http.x-plone-api-keys = "email-notification";
    } elseif (req.http.x-plone-api ~ "^POST @login-oidc$") {
        set req.http.x-plone-api-keys = "login-oidc";
    } elseif (req.http.x-plone-api ~ "^POST @login-authomatic$") {
        set req.http.x-plone-api-keys = "login-authomatic";
    } elseif (req.http.x-plone-api ~ "^(POST|PATCH) @comments$") {
        set req.http.x-plone-api-keys = "comments";
    } elseif (req.http.x-plone-api ~ "^POST @submit-form$") {
        set req.http.x-plone-api-keys = "submit-form";
    } elseif (req.http.x-plone-api ~ "^POST @validate-email-address$") {
        set req.http.x-plone-api-keys = "validate-email-address";
    } elseif (req.http.x-plone-api ~ "^POST @captchaverify$") {
        set req.http.x-plone-api-keys = "captchaverify";
    } elseif (req.http.x-plone-api ~ "^POST @connector-data$") {
        set req.http.x-plone-api-keys = "connector-data";
    } elseif (req.http.x-plone-api ~ "^POST @remove-background$") {
        set req.http.x-plone-api-keys = "remove-background";
    } elseif (req.http.x-plone-api ~ "^(PUT|POST|DELETE) @bookmark$") {
        set req.http.x-plone-api-keys = "bookmark";
    } elseif (req.http.x-plone-api ~ "^POST @querystring-search$") {
        set req.http.x-plone-api-keys = "querystring-search";
        if (req.http.x-plone-anonymous) {
            set req.http.x-plone-api-keys = "querystring-search-visitor";
        }
    } elseif (req.http.Content-Type ~ "(?i)^\s*application/json\s*(;|$)") {
        set req.http.x-plone-api-keys = "json";
    }
}

# Vulnerability scanning (OAT-014) and forced browsing (CWE-425) for other
# software: its login pages, admin interfaces and APIs.  One regular expression
# for each, with all its paths.  A site that has it next to Plone, behind this
# Varnish, allows it by name in the allow list:
#
#     ^software:wordpress$ -> allow
#
# In the root only, unless a name is unmistakable.  The name of an app
# (/jenkins, /grafana) is blocked by itself, with all below it: a site with a
# page of that name allows its path (^/jenkins(/|$) -> allow), so that
# plone_block_junk_system still applies below it.  Names that are also
# ordinary words or names (/manager, /exchange, /vpn, /debug, /hudson) need the
# path below them.
sub plone_detect_software {
    unset req.http.x-plone-software;
    # The parameters of WordPress (rest_route, postie, em_ajax) and of
    # Roundcube (_task) and S3 (list-type=2) on any path: a probe of the
    # site's root asks them of /.
    if (req.http.x-plone-path ~ "(?i)/(wp-(admin|content|includes|login|json)|xmlrpc)(\.php|/|$)|^/(wordpress|wp)(/|$)|/wp-config(\.|/|$)" ||
        req.url ~ "^[^?]*\?(?:.*&)?(?:rest_route|postie|em_ajax)=") {
        set req.http.x-plone-software = "wordpress";
    } elseif (req.http.x-plone-path ~ "(?i)^/(roundcube(/|$)|webmail/installer(/|$))" ||
              req.url ~ "^[^?]*\?(?:.*&)?_task=") {
        set req.http.x-plone-software = "roundcube";
    } elseif (req.http.x-plone-path ~ "(?i)^/(manager/html|jmx-console)(/|$)") {
        set req.http.x-plone-software = "tomcat";
    } elseif (req.http.x-plone-path ~ "(?i)^/nacos(/|$)") {
        set req.http.x-plone-software = "nacos";
    } elseif (req.http.x-plone-path ~ "(?i)^/druid/(submitlogin$|(index|login)\.html$|indexer/)") {
        set req.http.x-plone-software = "druid";
    } elseif (req.http.x-plone-path ~ "(?i)^/(v[23]/api-docs(/|$)|openapi\.json$|swagger(-ui)?(/|$|\.(json|js|html)$))") {
        set req.http.x-plone-software = "swagger";
    } elseif (req.http.x-plone-path ~ "(?i)^/(graphql(/|$)|graphiql(/|$|\.html$)|graphql\.schema$)") {
        set req.http.x-plone-software = "graphql";
    } elseif (req.http.x-plone-path ~ "(?i)^/(index|login)\.(action|do)$") {
        set req.http.x-plone-software = "struts";
    } elseif (req.http.x-plone-path ~ "(?i)^/((goform|boaform|gponform|webui)/)") {
        set req.http.x-plone-software = "router";
    } elseif (req.http.x-plone-path ~ "(?i)^/((owa|autodiscover)(/|$)|ecp/(current/|default\.flt$|ddi/))") {
        # Outlook on the web, Autodiscover, and the Exchange Control Panel:
        # the acronym ecp only with the paths of Exchange below it.
        set req.http.x-plone-software = "exchange";
    } elseif (req.http.x-plone-path ~ "(?i)^/(global-protect/((pre)?login\.esp$|portal/)|sslmgr(/|$)|(\+|%2b)csco[et](\+|%2b)/|remote/login(/|$)|dana-na(/|$)|vpn/(index\.html$|js/rdx/|pluginlist\.xml$)|vpns/|sslvpn/(login\.html|login/login)$)") {
        # GlobalProtect (also its SSL manager /sslmgr, CVE-2019-1579), Cisco
        # (+CSCOE+, and +CSCOT+ of CVE-2020-3452), Fortinet, Pulse Secure
        # (/dana-na), Citrix NetScaler (/vpn, and /vpns/ of CVE-2019-19781),
        # SonicWall (/sslvpn) and other SSL VPN appliances.  The ordinary
        # words vpn and sslvpn only with the files of the appliances; sslmgr
        # is no word, and is blocked by itself.
        set req.http.x-plone-software = "vpn";
    } elseif (req.http.x-plone-path ~ "(?i)^/umbraco(/|$)") {
        set req.http.x-plone-software = "umbraco";
    } elseif (req.http.x-plone-path ~ "(?i)^/sitecore(/|$)") {
        set req.http.x-plone-software = "sitecore";
    } elseif (req.http.x-plone-path ~ "(?i)^/((containers|images)/json$|v2/_catalog)") {
        set req.http.x-plone-software = "docker";
    } elseif (req.http.x-plone-path ~ "^/(_search|_all_dbs|_cat|_cluster|_snapshot|_nodes|_node|_config|_users)(/|$)") {
        # Elasticsearch and CouchDB.  Zope never publishes a name that starts
        # with _.
        set req.http.x-plone-software = "elasticsearch";
    } elseif (req.http.x-plone-path ~ "(?i)^/debug/pprof(/|$)") {
        set req.http.x-plone-software = "pprof";
    } elseif (req.http.x-plone-path ~ "(?i)^/(jenkins(/|$)|hudson/(script(text)?|credentials|api|asynchpeople|systeminfo|computer|configure|jobs?|view/all)(/|$)|(computer/\([^/)]+\)/)?systeminfo/?$)") {
        set req.http.x-plone-software = "jenkins";
    } elseif (req.http.x-plone-path ~ "(?i)^/(_vti_[a-z]+|_layouts)(/|$)") {
        set req.http.x-plone-software = "sharepoint";
    } elseif (req.http.x-plone-path ~ "(?i)^/grafana(/|$)") {
        set req.http.x-plone-software = "grafana";
    } elseif (req.http.x-plone-path ~ "(?i)^/(phpmyadmin|mysql|dbadmin)(/|$)") {
        set req.http.x-plone-software = "phpmyadmin";
    } elseif (req.http.x-plone-path ~ "(?i)^/adminer(/|$)") {
        set req.http.x-plone-software = "adminer";
    } elseif (req.http.x-plone-path ~ "(?i)^/rest/applinks/") {
        set req.http.x-plone-software = "atlassian";
    } elseif (req.http.x-plone-path ~ "(?i)^/server-(status|info)(/|$)") {
        set req.http.x-plone-software = "apache";
    } elseif (req.http.x-plone-path ~ "(?i)^/(telescope/|_debugbar(/|$))") {
        set req.http.x-plone-software = "laravel";
    } elseif (req.http.x-plone-path ~ "(?i)^/_profiler(/|$)") {
        set req.http.x-plone-software = "symfony";
    } elseif (req.http.x-plone-path ~ "(?i)^/jolokia(/|$)") {
        set req.http.x-plone-software = "jolokia";
    } elseif (req.http.x-plone-path ~ "(?i)^/sidekiq(/|$)") {
        set req.http.x-plone-software = "sidekiq";
    } elseif (req.http.x-plone-path ~ "(?i)^/rails/info(/|$)") {
        set req.http.x-plone-software = "rails";
    } elseif (req.http.x-plone-path ~ "(?i)^/v1/(kv|agent|catalog|acl)(/|$)") {
        set req.http.x-plone-software = "consul";
    } elseif (req.http.x-plone-path ~ "(?i)^/minio/" ||
              req.url ~ "^[^?]*\?(?:.*&)?list-type=2(?:&|$)") {
        # MinIO, and ListObjectsV2 of the S3 API.
        set req.http.x-plone-software = "minio";
    } elseif (req.http.x-plone-path ~ "(?i)^/sdk/" ||
              (req.method == "POST" && req.http.x-plone-path ~ "(?i)^/sdk$")) {
        # A site may have a page /sdk: only a POST to it is VMware's API.
        set req.http.x-plone-software = "vmware";
    } elseif (req.http.x-plone-path ~ "(?i)^/(actuator|heapdump)(/|$)") {
        set req.http.x-plone-software = "spring";
    } elseif (req.http.x-plone-path ~ "(?i)^/solr(/|$)") {
        set req.http.x-plone-software = "solr";
    } elseif (req.http.x-plone-path ~ "(?i)^/geoserver(/|$)") {
        set req.http.x-plone-software = "geoserver";
    } elseif (req.http.x-plone-path ~ "(?i)^/developmentserver(/|$)") {
        set req.http.x-plone-software = "sap";
    } elseif (req.http.x-plone-path ~ "(?i)^/api/v1/namespaces/") {
        set req.http.x-plone-software = "kubernetes";
    } elseif (req.http.x-plone-path ~ "(?i)^/(app/etc/local\.xml$|magento(/|$))") {
        set req.http.x-plone-software = "magento";
    } elseif (req.http.x-plone-path ~ "(?i)^/debug/default/view") {
        set req.http.x-plone-software = "yii";
    } elseif (req.http.x-plone-path ~ "(?i)^/ipfs(/|$)") {
        set req.http.x-plone-software = "ipfs";
    } elseif (req.http.x-plone-path ~ "(?i)^/gitlab(/|$)") {
        set req.http.x-plone-software = "gitlab";
    } elseif (req.http.x-plone-path ~ "(?i)^/kibana(/|$)") {
        set req.http.x-plone-software = "kibana";
    } elseif (req.http.x-plone-path ~ "(?i)^/sonarqube(/|$)") {
        set req.http.x-plone-software = "sonarqube";
    } elseif (req.http.x-plone-path ~ "(?i)^/nagios(/|$)") {
        set req.http.x-plone-software = "nagios";
    } elseif (req.http.x-plone-path ~ "(?i)^/zabbix(/|$)") {
        set req.http.x-plone-software = "zabbix";
    } elseif (req.http.x-plone-path ~ "(?i)^/aspnet_client(/|$)") {
        set req.http.x-plone-software = "iis";
    } elseif (req.http.x-plone-path ~ "(?i)^/drupal(/|$)") {
        set req.http.x-plone-software = "drupal";
    } elseif (req.http.x-plone-path ~ "(?i)^/joomla(/|$)") {
        set req.http.x-plone-software = "joomla";
    }
}

# Injection, path traversal and access to Zope's methods in the query string,
# also URL encoded or double encoded (CWE-174).  A false positive can
# be allowed for a path, with query: before it:
#
#     ^query:/formulas$ -> allow
#
# The patterns look anywhere in x-plone-query (the query string) or
# x-plone-params (the same without SearchableText).  Don't match on req.url
# with "\?.*" or "[?&][^&]*" before a pattern: that starts again at each ? or &,
# which takes half a second for a URL with 7000 question marks, and a long URL
# reaches pcre2_match_limit, a 503.
sub plone_block_junk_query {
    if (req.url !~ "\?") {
        return;
    }
    set req.http.x-plone-query = regsub(req.url, "^[^?]*\?", "");
    set req.http.x-plone-params = regsuball(req.http.x-plone-query, "(?i)(^|&)SearchableText=[^&]*", "");
    # Also the text of a criterion SearchableText in the query of GET
    # @querystring-search (Volto's search block with querystringSearchGet):
    # the string "v" after "i":"SearchableText" in its object.  The scan for
    # the "i" tries a letter, not a group, at each character
    # (pcre2_match_limit).
    if (req.method ~ "^(GET|HEAD)$" &&
        req.url ~ "(?:%40|@)querystring-search(?:/|%2[fF])*(?:\?|$)") {
        set req.http.x-plone-params = regsuball(req.http.x-plone-params,
            "(?i)((?:^|&)query=[^&]*?i(?<=%22i|\x22i)(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3a|:)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)SearchableText(?:%22|\x22)(?:(?!(?:%22|\x22)i(?:%22|\x22))(?:[^%&}]|%(?!7d)[0-9a-f]{2}))*?(?:%22|\x22)v(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3a|:)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22))(?:(?:%5c|\\)(?:u[0-9a-f]{4}|%[0-9a-f]{2}|[^%&])|%(?!22|5c)[0-9a-f]{2}|[^%&\x22\\])*+(?=%22|\x22)",
            "\1");
    }

    # The syntax of an attack, also in SearchableText.  Not the words: a visitor
    # may search for "union select", "sleep (children)" or "<script>".
    # - SQL injection (SQLi, CWE-89): UNION-based (union select with a value
    #   after it), time-based blind (a delay in an expression), error-based
    #   (functions that leak data in an error) and boolean-based (a quote with
    #   or 1=1);
    # - cross-site scripting (XSS, CWE-79): a tag with an event handler, or a
    #   script that calls something;
    # - Log4Shell (RCE, CVE-2021-44228): a JNDI lookup of Log4j, also
    #   obfuscated in nested lookups (${${lower:j}ndi:, ${::-j});
    # - protocol enforcement: control characters, such as the null byte
    #   (CWE-158), but not tab and line ends, which come along when text is
    #   pasted.
    # Invalid UTF-8 is fine here: old links have searches in Latin-1.
    #
    # More attacks, in every parameter but SearchableText (x-plone-params),
    # where a visitor may search for such text:
    # - UNION-based SQL injection (CWE-89) with a tab, a line break or an
    #   encoded comment between the words (UNION%09SELECT%09*,
    #   %2f**%2funion%2f**%2fselect);
    # - time-based blind SQL injection (CWE-89): a delay whatever comes before
    #   it (sleep(if(1=1,6,0)), ||pg_sleep(1));
    # - cross-site scripting (XSS, CWE-79) without a tag: an event handler
    #   after a quote, space or slash that calls something (onload=alert(,
    #   "onmouseover="alert(), or alert(document.domain), also encoded twice;
    #   a parameter name such as onderwerp=eval(2024) is no handler;
    # - server-side template injection (SSTI, CWE-1336): {{7*7}}, ${7*7},
    #   #{7*7} and {{groovy}} or {{async}} blocks;
    # - PHP-CGI argument injection (RCE, CVE-2024-4577): a parameter name that
    #   starts with an encoded soft hyphen, allow_url_include and
    #   auto_prepend_file;
    # - OS command injection (RCE, CWE-78): a value that starts with a pipe,
    #   semicolon, backtick or $( and then a command (|id, ;wget, $(curl ...),
    #   $(id), `id`, ;sleep 5, |echo ...).
    #
    # One chain: the first match names the attack.
    if (req.http.x-plone-query ~ "(?i)(\b|%[0-9a-f]{2})union(?:\s|\+|%20|/\*\*/)++(?:all(?:\s|\+|%20|/\*\*/)++)?select(?:\s|\+|%20|/\*\*/)++([0-9*]++(,|%2c)|null(,|%2c)|'|%27|[a-z_]+(\(|%28)|(\(|%28)select)" ||
        req.http.x-plone-params ~ "(?i)(?:\b|%[0-9a-f]{2})union(?:\s|\+|%(?:25)?(?:09|0a|0d|20)|(?:/|%2f)(?:\*|%2a){2}(?:/|%2f)){1,10}(?:all(?:\s|\+|%(?:25)?(?:09|0a|0d|20)|(?:/|%2f)(?:\*|%2a){2}(?:/|%2f)){1,10})?select(?:\s|\+|%(?:25)?(?:09|0a|0d|20)|(?:/|%2f)(?:\*|%2a){2}(?:/|%2f)){1,10}(?:[0-9]+(?:,|%2c)|null|\*|%2a|'|%27|[a-z_]+(?:\(|%28)|(?:\(|%28)select)" ||
        req.http.x-plone-query ~ "(?i)(select|and|or|if|[(,;'*/]|%2[789ac]|%3b)(?:\+|%20|\(|%28)*+(pg_)?sleep(\(|%28)[0-9]++(\)|%29)" ||
        req.http.x-plone-query ~ "(?i)(waitfor(?:\+|%20)++delay(?:\+|%20)++('|%27)|(extractvalue|updatexml)(\(|%28)[^&]*(,|%2c))" ||
        req.http.x-plone-query ~ "(?i)('|%27)(?:\+|%20)*+(or|and)(?:\+|%20)++('|%27)?([0-9]++)('|%27)?(=|%3d)('|%27)?[0-9]" ||
        req.http.x-plone-params ~ "(?i)(pg_)?sleep(\(|%28)(?:\+|%20)*+([0-9]++(?:\+|%20)*+(\)|%29)|if(\(|%28))") {
        set req.http.x-plone-waf = "query-attack attack-sqli CWE-89 CAPEC-66";
    } elseif (req.http.x-plone-query ~ "(?i)(<|%(25)?3c)(svg|img|iframe|body)(/|%2f|\+|%20)[^&]{0,100}on(load|error)(=|%3d)" ||
              req.http.x-plone-query ~ "(?i)(<|%(25)?3c)script[^&]{0,100}(alert|confirm|prompt|eval)(\(|%28)" ||
              req.http.x-plone-params ~ "(?i)(?:['\x22 +/]|%(?:25)?(?:2[027f]|09|0a|0d))on[a-z]{4,20}(?:=|%(?:25)?3d)(?:%(?:25)?2[27]|'|\+|%(?:25)?20){0,5}(?:alert|confirm|prompt|eval)(?:\(|%(?:25)?28|`|%(?:25)?60)|(?:alert|confirm|prompt)(?:\(|%(?:25)?28)(?:%(?:25)?2[27]|')?document(?:\.|_)(?:domain|cookie)") {
        set req.http.x-plone-waf = "query-attack attack-xss CWE-79 CAPEC-63";
    } elseif (req.http.x-plone-query ~ "(?i)(\$|%24)(\{|%7b)(jndi(:|%3a)|[^}&]{0,20}?(\$|%24)(\{|%7b)|(:|%3a){2}-)") {
        set req.http.x-plone-waf = "query-attack attack-rce CWE-917 CVE-2021-44228";
    } elseif (req.http.x-plone-query ~ "(?i)%(0[0-8bcef]|1[0-9a-f]|7f)") {
        set req.http.x-plone-waf = "query-attack attack-protocol CWE-158";
    } elseif (req.http.x-plone-params ~ "(?i)((\{|%7b){2}(?:\+|%20)*+[0-9]++(\*|%2a)[0-9]++(?:\+|%20)*+(\}|%7d){2}|(\$|%24|%23)(\{|%7b)(?:\+|%20)*+[0-9]++(\*|%2a)[0-9]++(?:\+|%20)*+(\}|%7d)|(\{|%7b){2}(groovy|async)\b)") {
        set req.http.x-plone-waf = "query-attack attack-ssti CWE-1336";
    } elseif (req.http.x-plone-params ~ "(?i)(^|&)%ad[a-z]|(allow_url_include|auto_prepend_file)(=|%3d)") {
        set req.http.x-plone-waf = "query-attack attack-injection-php CWE-78 CVE-2024-4577";
    } elseif (req.http.x-plone-params ~ "(?i)=(\||%7c|;|%3b|`|%60|\$\(|%24%28)(\+|%20|%09){0,5}(id|whoami|uname|cat|wget|curl|ping|nslookup|sh|bash|sleep|echo|expr|nc|python[0-9.]*+|perl)(?![A-Za-z0-9_])") {
        set req.http.x-plone-waf = "query-attack attack-rce CWE-78 CAPEC-88";
    }

    # Path traversal (CWE-22) and local file inclusion (LFI): OS files
    # (/etc/passwd, /etc/shadow, /etc/hosts, /etc/group, win.ini) and
    # file://, in any other parameter: a visitor may search for
    # ../../etc/passwd.
    if (req.http.x-plone-params ~ "(?i)((\.|%(25)?2e){2}(/|\\|%(25)?(2f|5c))){2}" ||
        req.http.x-plone-params ~ "(?i)((/|%(25)?2f)etc(?:/|%(?:25)?2f)++passwd|(?:/|\\|%(?:25)?(?:2f|5c))etc(?:/|%(?:25)?2f)++(?:shadow|hosts|group)\b|(=|/|\\|%(25)?(2f|5c))win\.ini|=file(:|%3a)(/|%2f){2})") {
        set req.http.x-plone-waf = "query-files attack-lfi CWE-22 CAPEC-126";
    }

    # URL encoding abuse (CWE-177), in every parameter but SearchableText: a
    # letter, digit or _ URL encoded in a value, and a JSON escape of a
    # printable character (\u0061 or %5Cu0061, which @querystring-search reads
    # in its query parameter).  They hide a name from the rules below, such
    # as %61llowedRolesAndUsers_range.  Browsers and Volto never encode them;
    # a % typed by a visitor is sent as %25.  The names of parameters are in
    # query-system.
    if (req.http.x-plone-params ~ "(?i)%(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)|(\\|%5c)u00[2-7][0-9a-f]") {
        set req.http.x-plone-waf = "query-encoded attack-protocol CWE-177";
    }
    # The allow list can switch that off (query:<path>), but not in the
    # value of a sort parameter or a criterion of plone.app.querystring
    # (query.i:records=%61llowedRolesAndUsers_range, sort_on:list=%54itle):
    # there it would hide the value from query-catalog and the virtual
    # patches for sorting (plone_block_junk).
    if (req.http.x-plone-params ~ "(?:^|&)(?:sort(?:_|-|%2[dD])(?:on|order|limit)|query(?:\.|%2[eE]))[^&=]*+=[^&]*%(?i:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") {
        set req.http.x-plone-waf = "query-encoded attack-protocol CWE-177";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Exposed dangerous methods (CWE-749): the admin interface of Zope, reached
    # through a parameter name, and its evasion with URL encoding (CWE-177).
    # :method or :action in a parameter name makes Zope publish what the
    # parameter names, after the path: /?portal_setup/manage_doImport:method=1
    # and /?:action=acl_users/manage_main.  Plone itself only has buttons with
    # :action in forms, for portlets and content rules.  Blocked, in every
    # parameter but SearchableText: such a marker together with a system object
    # of plone_block_junk_system (the same list),
    # or with a letter, digit or _ URL encoded; and in the whole query string a
    # parameter name with one encoded, which would hide the marker (URL
    # encoding abuse, CWE-177).  The allow list can't switch this off, not
    # even for allowed software.  Simple scans or atomic groups only: a long
    # query string must not backtrack.
    if (req.http.x-plone-params ~ "(:|%3[aA])(default_)?(method|action)(=|&|$|:|%3[aA]|\.|%2[eE])" &&
        req.http.x-plone-params ~ "(^|[&=/:]|%2[fF]|%3[aAdD])(portal_[A-Za-z0-9_]++|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(?:_[A-Za-z0-9_]++)?)(/|:|=|&|$|%2[fF]|%3[aAdD])") {
        set req.http.x-plone-waf = "query-system CWE-749 CAPEC-1";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    } elseif ((req.http.x-plone-params ~ "(:|%3[aA])(default_)?(method|action)(=|&|$|:|%3[aA]|\.|%2[eE])" &&
               req.http.x-plone-params ~ "(?i)%(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") ||
              req.http.x-plone-query ~ "(?i)(^|&)(?>[^&=%]*+(%(?!(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f))[^&=%]*+)*+)%(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") {
        set req.http.x-plone-waf = "query-system attack-protocol CWE-177";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # The same marker with a view of an add-on that plone_block_junk_path
    # blocks: /?metrics:method=1 and /?:action=@@metrics are /metrics.
    # Two scans again, no backtracking.
    if (req.http.x-plone-params ~ "(:|%3[aA])(default_)?(method|action)(=|&|$|:|%3[aA]|\.|%2[eE])" &&
        req.http.x-plone-params ~ "(^|[&=/:@]|%40|%2[bBfF]|%3[aAdD])(metrics|captcha(-|%2[dD])verify)(?:(?:/|%2[fF])(?:\.|%2[eE])?)*+([:=&]|%3[aAdD]|$)") {
        set req.http.x-plone-waf = "query-system CWE-749 CAPEC-1";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Authorization bypass through a user-controlled key (CWE-639): the
    # security filter of the catalog in a query, such as
    # allowedRolesAndUsers_range=min in /++api++/@search, shows private items
    # (Plone Security Hotfix 20261215).  Plone and Volto never send it, and
    # the allow list can't switch this off.  Encoded, it is query-system (in
    # a name) or query-encoded (in the value of a criterion), which it can't
    # switch off either.
    if (req.http.x-plone-params ~ "(?i)allowedRolesAndUsers") {
        set req.http.x-plone-waf = "query-catalog CWE-639";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    unset req.http.x-plone-query;
    unset req.http.x-plone-params;

    if (req.http.x-plone-waf) {
        if (plone_allow.get("query:" + regsub(req.url, "\?.*$", "")) != "allow") {
            call plone_waf_log;
            return (synth(400, "Bad Request"));
        }
        set req.http.x-plone-waf = "allowed";
        call plone_waf_log;
    }
}

# The rules on req.http.x-plone-path that a path in the allow list can't
# switch off: the admin interface, and the URL encoding that would hide it.
# Allowed software (software:<name>) skips them: it is not Plone.
sub plone_block_junk_system {
    # Admin interface restriction (attack surface reduction, CWE-749).
    # The tools of Plone and the system objects of Zope (those in the root of a
    # Plone 6.2 site and of Zope), and the ZMI (manage, manage_main and the
    # other manage_ methods): never on a public host.  Through acquisition Zope
    # finds them below every page too (/news/portal_catalog), also below
    # /ClassicUI.  Volto never sends a visitor there, and security hotfixes
    # keep closing holes in them.  Use the ZMI through the backend itself (an
    # SSH tunnel to the Zope port).  Names are case sensitive in Zope:
    # /contact/mailhost can be a page.  The same list is in
    # plone_block_junk_query.
    #
    # Classic UI uses a few views on them, only in the root of the site (or of
    # /ClassicUI), and those stay: the redirect to the login form when a page
    # needs a login (require_login), and the control panels Actions
    # (@@action-form) and Configuration Registry (portal_registry), which need
    # the Manager role.  And the traceback as text in the Errors control panel:
    # that one URL, with only the id of an entry (digits and dots).
    #
    # Single sign-on in Classic UI has its views on its plugin in acl_users,
    # for everyone (zope2.View): pas.plugins.oidc login, require_login,
    # callback (the provider sends the browser back there), logout and
    # backchannel-logout (a POST of the provider itself); wcs.samlauth sls,
    # acs (the POST of the SAML response), slo, logout, metadata and
    # require_login.  Only these names, right below a plugin, with the
    # method they are called with (POST for acs and backchannel-logout, GET
    # for the others), and not with another system object as the plugin
    # (acquisition finds /acl_users/MailHost/login), nor with Plone's own
    # plugins for logging in (credentials_cookie_auth/login logs in with the
    # password in the query string): the ZMI of the plugin and idp_metadata
    # of wcs.samlauth (ManagePortal) stay blocked.
    if (req.http.x-plone-path ~ "/(portal_[A-Za-z0-9_]++|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(?:_[A-Za-z0-9_]++)?)(/|$)" &&
        req.http.x-plone-path !~ "^(/ClassicUI)?/(acl_users/credentials_cookie_auth/require_login|portal_actions/[^/]+/[^/]+/@@action-form|portal_registry(/(@@)?(configuration_registry|configuration_registry_export_xml|delete-record)|/edit/[^/]+)?)$" &&
        req.url !~ "^(/ClassicUI)?/error_log/getLogEntryAsText\?id=[0-9.]+$" &&
        !(req.method ~ "^(GET|HEAD)$" &&
          req.http.x-plone-path ~ "^(/ClassicUI)?/acl_users/(?!(portal_[A-Za-z0-9_]++|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(_[A-Za-z0-9_]+)?|credentials_[A-Za-z0-9_]+|session)/)[A-Za-z0-9_.-]+/(login|require_login|callback|logout|sls|slo|metadata)$") &&
        !(req.method == "POST" &&
          req.http.x-plone-path ~ "^(/ClassicUI)?/acl_users/(?!(portal_[A-Za-z0-9_]++|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(_[A-Za-z0-9_]+)?|credentials_[A-Za-z0-9_]+|session)/)[A-Za-z0-9_.-]+/(acs|backchannel-logout)$")) {
        set req.http.x-plone-waf = "system CWE-749 CAPEC-1";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }

    # Protocol enforcement: URL encoding abuse (CWE-177), to evade the rule
    # above and those of plone_block_junk_path.  Letters, digits and _ URL
    # encoded, and the slash: Zope decodes them, /%70ortal_skins is
    # /portal_skins and /x%2fmanage_main is /x/manage_main.  Browsers, Plone
    # and Volto never encode them, and an id in Plone has no slash.
    if (req.http.x-plone-path ~ "(?i)%(2f|3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") {
        set req.http.x-plone-waf = "encoded attack-protocol CWE-177";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
}

# The rules on req.http.x-plone-path that the allow list can switch off: the
# ones where an editor's content can look like a scan.
sub plone_block_junk_path {
    # - Path traversal (CWE-22), also double encoded (CWE-174: %252e%252e%252f
    #   or %252e%252e/), and /etc/passwd, /etc/shadow and /etc/hosts;
    # - SQL injection (SQLi, CWE-89) after an apostrophe (union select,
    #   sleep(8): a Plone id has neither);
    # - cross-site scripting (XSS, CWE-79): an event handler that calls
    #   something, or alert(document.domain)
    #   (help'onmouseover=alert(document.domain)): a Plone id has no = and no
    #   call;
    # - OS command injection (RCE, CWE-78): a command after a semicolon or $(,
    #   also encoded (%3Bcurl%20...): a Plone id has no semicolon;
    # - protocol enforcement, invalid characters: those that are never in the
    #   path of a Plone site.  Double quotes, <>, backslash, {}, |, ^, backtick,
    #   encoded control characters (the null byte, CWE-158, and the CRLF of HTTP
    #   header injection, CWE-113: %0D%0A), and == or && from JavaScript cut out
    #   of the bundles.  This includes links scraped from the JSON in Volto's
    #   pages, with escaped slashes.
    if (req.http.x-plone-path ~ "(?i)(\.|%(?:25)*+2e){2}(/|\\|%(?:25)*+(2f|5c)|$)|etc(/|%(?:25)*+2f)passwd|(?:^|/|%(?:25)*+2f)etc(?:/|%(?:25)*+2f)(?:shadow|hosts)(?:/|$)") {
        set req.http.x-plone-waf = "characters attack-lfi CWE-22 CAPEC-126";
    } elseif (req.http.x-plone-path ~ "(?i)('|%27)[^/]{0,40}(union(?:\+|%20|/\*\*/)++(?:all(?:\+|%20)++)?select(\+|%20|\(|%28)|sleep(\(|%28)[0-9])") {
        set req.http.x-plone-waf = "characters attack-sqli CWE-89 CAPEC-66";
    } elseif (req.http.x-plone-path ~ "(?i)on[a-z]{4,20}(?:=|%(?:25)?3d)(?:%(?:25)?27|'|%(?:25)?20){0,5}(?:alert|confirm|prompt|eval)(?:\(|%(?:25)?28)|(?:alert|confirm|prompt)(?:\(|%(?:25)?28)(?:%(?:25)?27|')?document(?:\.|_)(?:domain|cookie)") {
        set req.http.x-plone-waf = "characters attack-xss CWE-79 CAPEC-63";
    } elseif (req.http.x-plone-path ~ "(?i)(?:;|%(?:25)?3b|\$\(|%(?:25)?24%(?:25)?28)(?:\+|%(?:25)?20|%(?:25)?09){0,5}(?:id|whoami|uname|cat|wget|curl|ping|nslookup|sh|bash|sleep|echo|nc|python[0-9.]*+|perl)(?![A-Za-z0-9_])") {
        set req.http.x-plone-waf = "characters attack-rce CWE-78 CAPEC-88";
    } elseif (req.http.x-plone-path ~ "(?i)%0[ad]") {
        set req.http.x-plone-waf = "characters attack-protocol CWE-113";
    } elseif (req.http.x-plone-path ~ "(?i)%(0[0-9a-f]|1[0-9a-f]|7f)") {
        set req.http.x-plone-waf = "characters attack-protocol CWE-158";
    } elseif (req.http.x-plone-path ~ "(?i)[\x22<>\\^`{|}]|%(22|3c|3e|5c|5e|60|7b|7c|7d)|==|&&") {
        set req.http.x-plone-waf = "characters attack-protocol CWE-20";
    }
    if (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }

    # Malformed requests of crawlers, not an attack.
    # Not a URL at all, but taken for one by crawlers that cut "links" out of
    # CSS, SVG and fonts: SVG path data (M1468 1156q...) and comma separated
    # lists (glyph names, polygon points).  And a segment that is only a *,
    # which is never an id in Plone: the VirtualHostMonster of Zope replaces
    # it with the first part of the host name (/* is /www), and then
    # plone.subrequest looks for the theme on a wrong path.
    if (req.http.x-plone-path ~ "(?i)/M-?[0-9]+(\.[0-9]+)?%20-?[0-9]+(\.[0-9]+)?[a-z]" ||
        req.http.x-plone-path ~ "/[^/]*,[^/]*,[^/]*,[^/]*" ||
        req.http.x-plone-path ~ "(^|/)(\*|%2[aA])(/|$)") {
        set req.http.x-plone-waf = "not-a-url";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }

    # Forced browsing (CWE-425): views of Plone add-ons that are open for
    # everyone (zope2.View) and below every page, but that nobody needs from
    # outside.  A site that does allows them by name:
    #
    #     ^addon:prometheus$ -> allow
    #
    # Only the view itself, not what is below it; a / at the end is nothing
    # to Zope (a /. gets the 400 of dot-segment).  In a parameter
    # (/?metrics:method=1) they are blocked in plone_block_junk_query and
    # plone_block_junk_body.
    #
    # - prometheus: metrics of collective.prometheus.  The objects the database
    #   loaded in the last 15 seconds tell which URLs cost the most.
    #   Prometheus reads it directly from the backend.  /news/metrics can also
    #   be a page: open with the policy basic, blocked with strict.
    # - kitkat: captcha-verify of eea.kitkat, which asks the captcha service
    #   whether a solution is right.  It does the same as POST @captchaverify,
    #   which its form uses and plone_block_api limits; nothing calls the view.
    if (req.http.x-plone-path ~ "^(?:/(?=/))*+(/(\+|%2[bB]){2}api(\+|%2[bB]){2}(?:/(?=/))*+)?/metrics/*+$|/((@|%40){2}|(\+|%2[bB]){2}view(\+|%2[bB]){2})metrics/*+$" ||
        (req.http.x-plone-path ~ "/metrics/*+$" &&
         var.global_get("plone_waf_policy") !~ "(?i)^(basic)?$")) {
        if (plone_allow.get("addon:prometheus") != "allow") {
            set req.http.x-plone-waf = "addon:prometheus CWE-425 CAPEC-87 OAT-014";
            call plone_waf_log;
            return (synth(404, "Not Found"));
        }
    } elseif (req.http.x-plone-path ~ "/((@|%40){2}|(\+|%2[bB]){2}view(\+|%2[bB]){2})?captcha(-|%2[dD])verify/*+$") {
        if (plone_allow.get("addon:kitkat") != "allow") {
            set req.http.x-plone-waf = "addon:kitkat CWE-425 CAPEC-87 OAT-014";
            call plone_waf_log;
            return (synth(404, "Not Found"));
        }
    }

    # Vulnerability scanning (OAT-014) and forced browsing (CWE-425) for
    # sensitive files (CRS: restricted file access, restricted file extension;
    # CWE-552, backups CWE-530), anywhere in the site:
    # - a segment starting with a dot (.git, .env, .ssh, .idea, glyph names
    #   like .notdef), except /.well-known/, also with the dot encoded
    #   (/%2Egit/config);
    # - extensions that are never Plone content: server side scripts,
    #   configuration, backups, private keys, logs, font glyph variants;
    # - copies of server side files (index.php.txt, database.sql.gz,
    #   config.yml.backup) and rotated logs (mail.log.1);
    # - directories and files of other software, and credentials: Django
    #   settings packages, SQLite databases, key files, web.config, htpasswd
    #   and kubeconfig;
    # - the cloud instance metadata address 169.254.169.254 as a segment, also
    #   encoded (server-side request forgery and open proxy probes for
    #   credentials, CWE-918).
    if (req.http.x-plone-path ~ "(?i)\.(bak|old|orig|save|swp)(/|$)" ||
        req.http.x-plone-path ~ "[^/]~(/|$)" ||
        req.http.x-plone-path ~ "(?i)\.(php[0-9]?|phtml|aspx?|jsp|sql|ya?ml|ini|conf|toml)[._~-][^/]*+/?$" ||
        req.http.x-plone-path ~ "(?i)\.log\.[0-9]++(\.gz)?/?$") {
        set req.http.x-plone-waf = "scan attack-lfi CWE-530 CAPEC-87 OAT-014";
    } elseif (req.http.x-plone-path ~ "(?i)/(\.|%2e)(?!well-known(/|$))[^/]" ||
        req.http.x-plone-path ~ "(?i)\.(php[0-9]?|phtml|asp|aspx|asax|asa|axd|jsp|cgi|env|ini|cfg|inc|sql|ya?ml|toml|lock|tf|tfstate(\.backup)?|tfvars(\.json)?|conf|cnf|pem|enc|gradle|properties|log|t?osf|ss[0-9]{2})(/|$)" ||
        req.http.x-plone-path ~ "(?i)/(node_modules|phpinfo|cgi-bin|_ignition|@fs|storage/logs|var/log)(/|$)" ||
        req.http.x-plone-path ~ "(?i)/((local_)?settings(_local)?|config|wsgi|manage)\.py/?$" ||
        req.http.x-plone-path ~ "(?i)/settings/[^/]*\.py/?$" ||
        req.http.x-plone-path ~ "(?i)/(id_(rsa|dsa|ecdsa|ed25519)|master\.key|secret_token\.rb|(aws-)?credentials(\.[a-z]+)?|appsettings(\.[^/]*)?\.json|postman(_collection)?\.json|(db|database)\.(sqlite3?|db)|(production|development|staging|test|oauth-(private|public))\.key|web\.config|htpasswd|kubeconfig|maillog)/?$" ||
        req.http.x-plone-path ~ "(?i)^/kube/config/?$") {
        set req.http.x-plone-waf = "scan attack-lfi CWE-552 CAPEC-87 OAT-014";
    } elseif (req.http.x-plone-path ~ "(?i)(^|/|%2f)169\.254\.169\.254(/|:|%2f|%3a|$)") {
        set req.http.x-plone-waf = "scan attack-ssrf CWE-918 CAPEC-664";
    }
    if (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }

    # The same, only in the root of the site: here they are scans, deeper in
    # the site they may be files that editors uploaded.  Compressed files
    # but the sitemaps, cloud credentials (serviceAccountKey.json,
    # GoogleService-Info.plist), and code and configuration below /config/
    # (also with ;.css after it).  And paths that scanners ask for, of
    # software that is not known (other software is in
    # plone_detect_software).
    if (req.http.x-plone-path ~ "(?i)^/([^/]*\.(zip|tar|tgz|tar\.gz|rar|7z|py|rb|sh|md|key|crt|db|sqlite3?|config)|(package(-lock)?|composer|tsconfig|jsconfig|angular|vercel|railway|settings|secrets|mix-manifest|appsettings|firebase|app|config)\.json|[^/]*\.config\.(js|ts|mjs|cjs)|(make|rake|cap|gem|pip|proc|vagrant|gulp|grunt|jenkins|brew|docker)file(\.lock|\.js)?|(crossdomain|clientaccesspolicy|phpunit|pom)\.xml|(requirements|build|env)\.txt|(client_secrets|auth)\.json|(env|__env|env-config|aws-exports|config|settings)\.js|[^/]*\.js\.map|main\.dart\.js|firebase-messaging-sw\.js|direnv|consul\.kv|env|hnap1)$" ||
        req.http.x-plone-path ~ "(?i)^/(odinhttpcall|evox/)" ||
        req.http.x-plone-path ~ "(?i)^/(?!sitemap[0-9]*\.xml\.gz/?$)[^/]*\.(gz|bz2|tbz2?|xz|zst)/?$" ||
        (req.http.x-plone-path ~ "(?i)^/[^/]*\.(json|plist)/?$" &&
         req.http.x-plone-path ~ "(?i)service-?account|firebase-|gcp-|google-?service|google-credentials|azure|aws|amplify|credentials|\.tfvars") ||
        (req.http.x-plone-path ~ "(?i)^/config/" &&
         req.http.x-plone-path ~ "(?i)\.(?:json|js|rb|py|conf|key|sh)(?:;[^/]*+)?/?$|\.(?:php|ya?ml)[^/]*+/?$")) {
        set req.http.x-plone-waf = "scan-root attack-lfi CWE-552 CAPEC-87 OAT-014";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }
}

# Rate limiting per client IP address (CWE-770), against scraping (OAT-011),
# vulnerability scanning (OAT-014) and small application layer (L7) denial of
# service (OAT-015).  No protection against a distributed (DDoS) or volumetric
# (L3/L4) attack: that takes a service in front of the network.
#
# Only requests that go to Plone count, cache hits are cheap, so Varnish
# keeps absorbing peaks.  100 requests per 10s per client: in production
# logs that only hit scrapers and scanners.  Requests with a login cookie or
# Authorization get 300, for several editors behind one office address
# (a client can send a fake cookie too, so 300 is the real ceiling).
#
# The calls of the REST API that cost a visitor nothing and Plone or others
# a lot have a limit of their own, for every client: Plone treats a forged
# token as a visitor, so a cookie can't buy more.  Far above what Volto
# sends for one person (tests/record):
#
#     ratelimit-login     POST @login and the login forms of Classic UI:
#                         10 a minute; HTTP Basic authentication once the
#                         failed ones used that up (credential stuffing and
#                         cracking, OAT-008, OAT-007).  Not the return from
#                         single sign-on: the provider checks the password,
#                         and the colleagues behind one address log in
#                         there in the morning.
#     ratelimit-mail      POST @email-notification, a password reset (not a
#                         password change) and @validate-email-address of
#                         the form block: 20 an hour (mail to anyone,
#                         spamming, OAT-017)
#     ratelimit-form      POST @submit-form, a form of the form block: 60 an
#                         hour, for a registration from one office or
#                         school (spamming, OAT-017)
#     ratelimit-users     POST @users, registering: 20 an hour (account
#                         creation, OAT-019)
#     ratelimit-comments  POST @comments: 60 an hour (spamming, OAT-017)
#     ratelimit-search    a full text search (SearchableText, in @search or
#                         @querystring-search) without a token or login
#                         cookie: 30 a minute (OAT-015).  Editors search as
#                         they type in Volto's object browser.
#
# The path as Zope reads it (@login/ is @login).  An IPv6 client counts per
# /64.
#
# Each limit is a setting in the site's own vcl_init, "<number>/<period>",
# with the name of the limit (client, auth, login, mail, form, users,
# comments, search) after plone_ratelimit_:
#
#     sub vcl_init {
#         var.global_set("plone_ratelimit_form", "200/1h");
#     }
#
# The defaults are in plone_ratelimit_setting (client.vcl).
#
# Rejected requests are logged, see them with:
#   varnishlog -g request -q 'VCL_Log ~ "^waf:" and RespStatus == 429'
sub plone_ratelimit {
    # The path as Zope reads it, without empty and . segments: @login/ and
    # @login/. are @login.  Without the query string, which the rules below
    # read in req.url: a copy of it doesn't fit in workspace_client for the
    # longest URLs (url-length).
    set req.http.x-plone-rl = regsuball(regsub(req.url, "\?.*$", ""),
        "(?i)/(\.|%2e)?(?=/|$)", "");
    # The login limit, for the first two branches (plone_ratelimit_setting,
    # client.vcl).
    var.set("plone_ratelimit", "login");
    call plone_ratelimit_setting;
    if ((req.method == "POST" &&
         (req.http.x-plone-rl ~ "^[^?]*/(@|%40)login$" ||
          req.http.x-plone-rl ~ "(?i)^[^?]*/((@|%40){2}|(\+|%2b){2}view(\+|%2b){2})?(login|login_form|failsafe_login)$")) ||
        req.url ~ "[?&]__ac_password(([:.]|%3[aA]|%2[eE])[^=&]*)?=" || req.http.x-plone-login) {
        # The REST API, and the login forms of Classic UI (also below
        # ++api++, where Volto sites have them too).  A password in the query
        # string or a form on any page (PAS reads __ac_password everywhere,
        # also with a converter, its : or . URL encoded too), and in a JSON
        # body (x-plone-login, plone_block_junk_body).
        if (vsthrottle.is_denied("login:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period"))) {
            set req.http.x-plone-waf = "ratelimit-login CWE-307 OAT-008";
        }
    } elseif (req.http.Authorization ~ "(?i)^\s*basic\s" &&
              vsthrottle.remaining("login:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period")) < 1) {
        # HTTP Basic authentication checks a password on any URL: refused
        # once the failed ones (plone_deliver counts a 401) or the logins
        # above used up the limit.  A script with the right password isn't
        # counted.
        set req.http.x-plone-waf = "ratelimit-login CWE-307 OAT-008";
    }
    # The limits of the endpoints count apart from the login limit: a login
    # and password in the JSON of POST @users or @submit-form (the login of
    # plone.restapi reads them from any JSON body) count for both, and a 429
    # comes when either is used up.  The first one names the rule.
    if (req.method == "POST" && !req.http.x-plone-nomail &&
              req.http.x-plone-rl ~ "^[^?]*/(@|%40)(email-notification|validate-email-address|users/[^/?]+/reset-password)$") {
        # A password change has a body, and sends no mail.  The form block
        # mails a code to any address typed in (@validate-email-address).
        var.set("plone_ratelimit", "mail");
        call plone_ratelimit_setting;
        if (vsthrottle.is_denied("mail:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period")) && !req.http.x-plone-waf) {
            set req.http.x-plone-waf = "ratelimit-mail CWE-799 OAT-017";
        }
    } elseif (req.method == "POST" && req.http.x-plone-rl ~ "^[^?]*/(@|%40)submit-form$") {
        var.set("plone_ratelimit", "form");
        call plone_ratelimit_setting;
        if (vsthrottle.is_denied("form:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period")) && !req.http.x-plone-waf) {
            set req.http.x-plone-waf = "ratelimit-form CWE-799 OAT-017";
        }
    } elseif (req.method == "POST" && req.http.x-plone-rl ~ "^[^?]*/(@|%40)users$") {
        var.set("plone_ratelimit", "users");
        call plone_ratelimit_setting;
        if (vsthrottle.is_denied("users:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period")) && !req.http.x-plone-waf) {
            set req.http.x-plone-waf = "ratelimit-users CWE-799 OAT-019";
        }
    } elseif (req.method == "POST" && req.http.x-plone-rl ~ "^[^?]*/(@|%40)comments(/[^/?]*)?$") {
        var.set("plone_ratelimit", "comments");
        call plone_ratelimit_setting;
        if (vsthrottle.is_denied("comments:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period")) && !req.http.x-plone-waf) {
            set req.http.x-plone-waf = "ratelimit-comments CWE-799 OAT-017";
        }
    } elseif (req.http.Cookie !~ "(^|;\s*)(__ac|auth_token)=" && !req.http.Authorization &&
              ((req.http.x-plone-rl ~ "/(@|%40)search$" &&
                req.url ~ "^[^?]*\?(.*&)?SearchableText(([:.]|%3[aA]|%2[eE])[^=&]*)?=[^&]") ||
               (req.http.x-plone-rl ~ "/(@|%40)querystring-search$" &&
                req.url ~ "^[^?]*\?(.*&)?query=[^&]*SearchableText") ||
               req.http.x-plone-fts)) {
        # Also with a converter (its : or . URL encoded too), and in a query
        # of @querystring-search (in its query string, or in its body:
        # x-plone-fts, set by plone_block_junk_json).
        var.set("plone_ratelimit", "search");
        call plone_ratelimit_setting;
        if (vsthrottle.is_denied("search:" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period")) && !req.http.x-plone-waf) {
            set req.http.x-plone-waf = "ratelimit-search CWE-770 OAT-015";
        }
    }
    unset req.http.x-plone-rl;
    unset req.http.x-plone-fts;
    unset req.http.x-plone-login;
    unset req.http.x-plone-nomail;
    if (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(429, "Too Many Requests"));
    }
    if (req.http.Cookie ~ "(^|;\s*)(__ac|auth_token)=" || req.http.Authorization) {
        var.set("plone_ratelimit", "auth");
    } else {
        var.set("plone_ratelimit", "client");
    }
    call plone_ratelimit_setting;
    if (vsthrottle.is_denied(var.get("plone_ratelimit") + ":" + req.http.x-client-key, var.get_int("plone_ratelimit_limit"), var.get_duration("plone_ratelimit_period"))) {
        call plone_ratelimit_log;
        return (synth(429, "Too Many Requests"));
    }
}

sub plone_ratelimit_log {
    set req.http.x-plone-waf = "ratelimit CWE-770 OAT-015";
    call plone_waf_log;
}
