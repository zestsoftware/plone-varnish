# Part of plone/protection.vcl, which includes it: the rules on the query
# string.
vcl 4.1;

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

    # Server-side request forgery (SSRF, CWE-918), in any other parameter: the
    # instance metadata address of a cloud (169.254.169.254 of AWS, Azure,
    # Hetzner and others, also in [::ffff:...], after user@, as a number, or
    # with a host name around it; metadata.google.internal; 100.100.100.200
    # of Alibaba Cloud) and gopher:// or dict:// URLs, which talk to services
    # on the internal network (gopher://127.0.0.1:6379/_INFO).  Scanners put
    # them in parameters like url, page and return_url and hope that the
    # server fetches them.
    if (req.http.x-plone-params ~ "(?i)(?<![0-9.])169(?:\.|%(?:25)?2e)254(?:\.|%(?:25)?2e)169(?:\.|%(?:25)?2e)254(?![0-9])|metadata(?:\.|%(?:25)?2e)google(?:\.|%(?:25)?2e)internal|(?<![0-9.])100(?:\.|%(?:25)?2e)100(?:\.|%(?:25)?2e)100(?:\.|%(?:25)?2e)200(?![0-9])|(?<![0-9a-z])(?:2852039166|0xa9fea9fe)(?![0-9a-z])|(?:^|=)(?:gopher|dict)(?::|%(?:25)?3a)(?:/|%(?:25)?2f){2}") {
        set req.http.x-plone-waf = "query-ssrf attack-ssrf CWE-918 CAPEC-664";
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
