# Part of plone/protection.vcl, which includes it: the entry point of the
# rules.  The limits, the User-Agent and the Referer, Range, the methods,
# Content-Type, XML-RPC and the encoding of the URL; then it calls the rules
# of the other files in plone/waf/.
vcl 4.1;

import std;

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

    # No logins, with the setting plone_allow_login_from (login.vcl).
    call plone_block_login;
}
