# Requests answered without the backend, and a rate limit.
#
#     include "plone/client.vcl";
#     include "plone/protection.vcl";
#
# req.url must be the public path of the site: the VirtualHostMonster
# rewrite happens behind Varnish.  Call plone_block_junk in vcl_recv after
# plone_detect_client_ip, and plone_ratelimit in vcl_miss and vcl_pass.
#
# Each blocked request logs the rule that blocked it:
#   varnishlog -g request -q 'VCL_Log ~ "^block_junk:"'
vcl 4.1;

import cfg;
import std;
import vsthrottle;

sub vcl_init {
    # Paths that skip the path rules of plone_block_junk, for false
    # positives.  One regular expression per line, matched against the path
    # without the query string:
    #
    #     (?i)^/downloads/backup\.zip$ -> allow
    #
    # No comments: a line that is not "<regexp> -> allow" makes vmod_cfg
    # ignore the whole file and keep the rules it had (a VCL_Error in
    # varnishlog).  Changes are picked up within 10 seconds, without a reload.
    # The image has an empty file; a site mounts a directory over
    # /etc/varnish/allow/ (not the file itself: editors replace a file, and a
    # bind mount of a file keeps showing the old one).
    new plone_allow = cfg.rules("file:///etc/varnish/allow/plone.rules", period=10);
}

sub plone_block_junk {
    # PURGE and BAN never reach the backend: plone_purge_allowed decides.  A
    # BAN has a regular expression as its URL.
    if (req.method == "PURGE" || req.method == "BAN") {
        return;
    }

    # A scraper on a proxy network (about 300 addresses at once) with this
    # truncated user agent.  Browsers send more.
    if (req.http.User-Agent == "Mozilla/5.0 (Windows NT 10.0; Win64; x64)") {
        std.log("block_junk:user-agent");
        return (synth(403, "Forbidden"));
    }
    # The same, cut off after AppleWebKit: Chrome and Safari always send
    # "(KHTML, like Gecko)" after it.  Hundreds of cloud addresses at once,
    # scanning for .git, .env and the like.
    if (req.http.User-Agent ~ "^Mozilla/5\.0 \([^)]*\) AppleWebKit/[0-9.]+$") {
        std.log("block_junk:user-agent");
        return (synth(403, "Forbidden"));
    }
    # The Censys scanner: not a search engine, it brings no visitors.
    if (req.http.User-Agent ~ "CensysInspect/") {
        std.log("block_junk:user-agent");
        return (synth(403, "Forbidden"));
    }
    # The syntax of an attack in the user agent: an SQL delay (sleep(8),
    # pg_sleep(1), waitfor delay '...'), union select, a Log4j lookup (also
    # hidden in nested lookups: ${${lower:j}ndi:, ${::-j}), Shellshock
    # (() { :; };).  No browser or crawler sends that.
    if (req.http.User-Agent ~ "(?i)\b(pg_)?sleep\s{0,5}\(\s{0,5}[0-9]+\s{0,5}\)|\bunion\s{1,10}(all\s{1,10})?select\s|waitfor\s{1,10}delay\s{1,10}'|\$\{(jndi:|[^}]{0,20}\$\{|::-)|\(\)\s{0,5}\{\s{0,5}:\s{0,5};\s{0,5}\}\s{0,5};") {
        std.log("block_junk:ua-attack");
        return (synth(400, "Bad Request"));
    }

    # Open proxy probes with CONNECT, and TRACE/TRACK.  (An absolute URL,
    # GET http://other.host/path, Varnish itself turns into a path and a
    # Host header, for which Traefik has no router.)
    if (req.method ~ "^(CONNECT|TRACE|TRACK)$") {
        std.log("block_junk:method");
        return (synth(405, "Method Not Allowed"));
    }

    # The rules on the path come first, those on the query string
    # (plone_block_junk_query, b_start, sort_on) after them.
    set req.http.x-plone-path = regsub(req.url, "\?.*$", "");

    # Invalid UTF-8 (bytes cut out of font files and the like) gives a server
    # error in Zope.  Valid sequences are removed, a high byte left over is
    # invalid.
    if (regsuball(req.http.x-plone-path,
            "(?i)%(c[2-9a-f]|d[0-9a-f])%[89ab][0-9a-f]|%e[0-9a-f](%[89ab][0-9a-f]){2}|%f[0-4](%[89ab][0-9a-f]){3}",
            "") ~ "(?i)%[89a-f][0-9a-f]") {
        std.log("block_junk:utf-8");
        return (synth(400, "Bad Request"));
    }

    # The path rules, unless the path, or the other software that it belongs
    # to, is in the allow list.
    call plone_detect_software;
    if (plone_allow.get(req.http.x-plone-path) == "allow" ||
        (req.http.x-plone-software &&
         plone_allow.get("software:" + req.http.x-plone-software) == "allow")) {
        std.log("block_junk:allowed");
    } elseif (req.http.x-plone-software) {
        std.log("block_junk:software:" + req.http.x-plone-software);
        return (synth(404, "Not Found"));
    } else {
        call plone_block_junk_path;
    }
    unset req.http.x-plone-software;
    unset req.http.x-plone-path;

    call plone_block_junk_query;

    # The Zope converter of b_start:int (also URL encoded, b_start%3Aint)
    # gives a server error in Plone for a value that is not an integer
    # (empty, letters, injection attempts).
    if (req.url ~ "[?&]b_start(:|%3[aA])int=([^&]*[^0-9&][^&]*)?(&|$)") {
        std.log("block_junk:b_start");
        return (synth(400, "Bad Request"));
    }

    # b_start more than once, or as a list (b_start:int:list): Zope passes
    # a list, and the batch code that expects a number gives a server error.
    # Crawlers that keep appending &b_start:int=12 to the links they follow.
    if (req.url ~ "[?&]b_start(:|%3[aA]|=)[^#]*&b_start(:|%3[aA]|=)" ||
        req.url ~ "(?i)[?&]b_start(:|%3a)([a-z]+(:|%3a))?list(=|&|$)") {
        std.log("block_junk:b_start");
        return (synth(400, "Bad Request"));
    }

    # sort_on is the name of a catalog index: letters, digits and _.  Other
    # values (SQL injection, markup) give a server error in the catalog.
    if (req.url ~ "[?&]sort_on=[^&]*[^A-Za-z0-9_&]") {
        std.log("block_junk:sort_on");
        return (synth(400, "Bad Request"));
    }
}

# Other software that scanners look for: one regular expression for each, with
# all its paths.  A site that has it next to Plone, behind this Varnish, allows
# it by name in the allow list:
#
#     ^software:wordpress$ -> allow
#
# In the root only, unless a name is unmistakable.  The name of an app
# (/jenkins, /grafana) is blocked by itself, with all below it: a site with a
# page of that name allows the software by name.  Names that are also
# ordinary words or names (/manager, /exchange, /vpn, /debug, /hudson) need the
# path below them.
sub plone_detect_software {
    unset req.http.x-plone-software;
    if (req.http.x-plone-path ~ "(?i)/(wp-(admin|content|includes|login|json)|xmlrpc)(\.php|/|$)|^/(wordpress|wp)(/|$)") {
        set req.http.x-plone-software = "wordpress";
    } elseif (req.http.x-plone-path ~ "(?i)^/(manager/html|jmx-console)(/|$)") {
        set req.http.x-plone-software = "tomcat";
    } elseif (req.http.x-plone-path ~ "(?i)^/nacos(/|$)") {
        set req.http.x-plone-software = "nacos";
    } elseif (req.http.x-plone-path ~ "(?i)^/druid/(submitlogin$|index\.html$|indexer/)") {
        set req.http.x-plone-software = "druid";
    } elseif (req.http.x-plone-path ~ "(?i)^/(v[23]/api-docs(/|$)|openapi\.json$|swagger(-ui)?(/|$|\.(json|js|html)$))") {
        set req.http.x-plone-software = "swagger";
    } elseif (req.http.x-plone-path ~ "(?i)^/(graphql(/|$)|graphiql(/|$|\.html$)|graphql\.schema$)") {
        set req.http.x-plone-software = "graphql";
    } elseif (req.http.x-plone-path ~ "(?i)^/(index|login)\.(action|do)$") {
        set req.http.x-plone-software = "struts";
    } elseif (req.http.x-plone-path ~ "(?i)^/((goform|boaform|gponform|webui)/)") {
        set req.http.x-plone-software = "router";
    } elseif (req.http.x-plone-path ~ "(?i)^/(owa|autodiscover)(/|$)") {
        set req.http.x-plone-software = "exchange";
    } elseif (req.http.x-plone-path ~ "(?i)^/(global-protect/(login\.esp$|portal/)|(\+|%2b)cscoe(\+|%2b)/|remote/login(/|$))") {
        set req.http.x-plone-software = "vpn";
    } elseif (req.http.x-plone-path ~ "(?i)^/umbraco(/|$)") {
        set req.http.x-plone-software = "umbraco";
    } elseif (req.http.x-plone-path ~ "(?i)^/sitecore(/|$)") {
        set req.http.x-plone-software = "sitecore";
    } elseif (req.http.x-plone-path ~ "(?i)^/((containers|images)/json$|v2/_catalog)") {
        set req.http.x-plone-software = "docker";
    } elseif (req.http.x-plone-path ~ "^/(_search|_all_dbs|_cat)(/|$)") {
        set req.http.x-plone-software = "elasticsearch";
    } elseif (req.http.x-plone-path ~ "(?i)^/debug/pprof(/|$)") {
        set req.http.x-plone-software = "pprof";
    } elseif (req.http.x-plone-path ~ "(?i)^/(jenkins(/|$)|hudson/(script(text)?|credentials|api|asynchpeople|systeminfo|computer|configure|jobs?|view/all)(/|$))") {
        set req.http.x-plone-software = "jenkins";
    } elseif (req.http.x-plone-path ~ "(?i)^/(_vti_[a-z]+|_layouts)(/|$)") {
        set req.http.x-plone-software = "sharepoint";
    } elseif (req.http.x-plone-path ~ "(?i)^/grafana(/|$)") {
        set req.http.x-plone-software = "grafana";
    } elseif (req.http.x-plone-path ~ "(?i)^/phpmyadmin(/|$)") {
        set req.http.x-plone-software = "phpmyadmin";
    } elseif (req.http.x-plone-path ~ "(?i)^/adminer(/|$)") {
        set req.http.x-plone-software = "adminer";
    } elseif (req.http.x-plone-path ~ "(?i)^/rest/applinks/") {
        set req.http.x-plone-software = "atlassian";
    } elseif (req.http.x-plone-path ~ "(?i)^/server-(status|info)(/|$)") {
        set req.http.x-plone-software = "apache";
    } elseif (req.http.x-plone-path ~ "(?i)^/telescope/") {
        set req.http.x-plone-software = "laravel";
    } elseif (req.http.x-plone-path ~ "(?i)^/sdk/" ||
              (req.method == "POST" && req.http.x-plone-path ~ "(?i)^/sdk$")) {
        # A site may have a page /sdk: only a POST to it is VMware's API.
        set req.http.x-plone-software = "vmware";
    } elseif (req.http.x-plone-path ~ "(?i)^/actuator(/|$)") {
        set req.http.x-plone-software = "spring";
    } elseif (req.http.x-plone-path ~ "(?i)^/solr(/|$)") {
        set req.http.x-plone-software = "solr";
    } elseif (req.http.x-plone-path ~ "(?i)^/geoserver(/|$)") {
        set req.http.x-plone-software = "geoserver";
    } elseif (req.http.x-plone-path ~ "(?i)^/developmentserver(/|$)") {
        set req.http.x-plone-software = "sap";
    } elseif (req.http.x-plone-path ~ "(?i)^/api/v1/namespaces/") {
        set req.http.x-plone-software = "kubernetes";
    } elseif (req.http.x-plone-path ~ "(?i)^/app/etc/local\.xml$") {
        set req.http.x-plone-software = "magento";
    } elseif (req.http.x-plone-path ~ "(?i)^/debug/default/view") {
        set req.http.x-plone-software = "yii";
    } elseif (req.http.x-plone-path ~ "(?i)^/ipfs(/|$)") {
        set req.http.x-plone-software = "ipfs";
    }
}

# Attacks in the query string, also URL encoded (twice).  A false positive can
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
    unset req.http.x-plone-attack;
    if (req.url !~ "\?") {
        return;
    }
    set req.http.x-plone-query = regsub(req.url, "^[^?]*\?", "");
    set req.http.x-plone-params = regsuball(req.http.x-plone-query, "(?i)(^|&)SearchableText=[^&]*", "");

    # The syntax of an attack, also in SearchableText.  Not the words: a visitor
    # may search for "union select", "sleep (children)" or "<script>".
    # - SQL: union select with a value after it, a delay in an expression,
    #   functions that leak data in an error, a quote with or 1=1;
    # - script: a tag with an event handler, or a script that calls something;
    # - a lookup of Log4j (also hidden in nested lookups: ${${lower:j}ndi:,
    #   ${::-j}), and control characters (not tab and line ends, which
    #   come along when text is pasted).
    # Invalid UTF-8 is fine here: old links have searches in Latin-1.
    if (req.http.x-plone-query ~ "(?i)(\b|%[0-9a-f]{2})union(\s|\+|%20|/\*\*/)+(all(\s|\+|%20|/\*\*/)+)?select(\s|\+|%20|/\*\*/)+([0-9*]+(,|%2c)|null(,|%2c)|'|%27|[a-z_]+(\(|%28)|(\(|%28)select)" ||
        req.http.x-plone-query ~ "(?i)(select|and|or|if|[(,;'*/]|%2[789ac]|%3b)(\+|%20|\(|%28)*(pg_)?sleep(\(|%28)[0-9]+(\)|%29)" ||
        req.http.x-plone-query ~ "(?i)(waitfor(\+|%20)+delay(\+|%20)+('|%27)|(extractvalue|updatexml)(\(|%28)[^&]*(,|%2c))" ||
        req.http.x-plone-query ~ "(?i)('|%27)(\+|%20)*(or|and)(\+|%20)+('|%27)?([0-9]+)('|%27)?(=|%3d)('|%27)?[0-9]" ||
        req.http.x-plone-query ~ "(?i)(<|%(25)?3c)(svg|img|iframe|body)(/|%2f|\+|%20)[^&]{0,100}on(load|error)(=|%3d)" ||
        req.http.x-plone-query ~ "(?i)(<|%(25)?3c)script[^&]{0,100}(alert|confirm|prompt|eval)(\(|%28)" ||
        req.http.x-plone-query ~ "(?i)(\$|%24)(\{|%7b)(jndi(:|%3a)|[^}&]{0,20}?(\$|%24)(\{|%7b)|(:|%3a){2}-)" ||
        req.http.x-plone-query ~ "(?i)%(0[0-8bcef]|1[0-9a-f]|7f)") {
        set req.http.x-plone-attack = "query-attack";
    }

    # More attacks, in every parameter but SearchableText, where a visitor may
    # search for such text:
    # - SQL: a delay whatever comes before it (sleep(if(1=1,6,0)), ||pg_sleep(1));
    # - template injection: {{7*7}}, ${7*7}, #{7*7} and {{groovy}} or {{async}}
    #   blocks;
    # - PHP-CGI arguments (CVE-2024-4577): a parameter name that starts with an
    #   encoded soft hyphen, allow_url_include and auto_prepend_file;
    # - shell commands: a value that starts with a pipe, semicolon, backtick or
    #   $( and then a command (|id, ;wget, $(curl ...), $(id), `id`, ;sleep 5,
    #   |echo ...).
    if (req.http.x-plone-params ~ "(?i)(pg_)?sleep(\(|%28)(\+|%20)*([0-9]+(\+|%20)*(\)|%29)|if(\(|%28))" ||
        req.http.x-plone-params ~ "(?i)((\{|%7b){2}(\+|%20)*[0-9]+(\*|%2a)[0-9]+(\+|%20)*(\}|%7d){2}|(\$|%24|%23)(\{|%7b)(\+|%20)*[0-9]+(\*|%2a)[0-9]+(\+|%20)*(\}|%7d)|(\{|%7b){2}(groovy|async)\b)" ||
        req.http.x-plone-params ~ "(?i)(^|&)%ad[a-z]|(allow_url_include|auto_prepend_file)(=|%3d)" ||
        req.http.x-plone-params ~ "(?i)=(\||%7c|;|%3b|`|%60|\$\(|%24%28)(\+|%20|%09){0,5}(id|whoami|uname|cat|wget|curl|ping|nslookup|sh|bash|sleep|echo|expr|nc|python[0-9.]*|perl)(\+|%20|%09|&|$|%7c|%3b|%26|\||;|`|%60|\)|%29)") {
        set req.http.x-plone-attack = "query-attack";
    }

    # Path traversal and files of the server, in any other parameter: a visitor
    # may search for ../../etc/passwd.
    if (req.http.x-plone-params ~ "(?i)((\.|%(25)?2e){2}(/|\\|%(25)?(2f|5c))){2}" ||
        req.http.x-plone-params ~ "(?i)((/|%(25)?2f)etc(/|%(25)?2f)+passwd|(=|/|\\|%(25)?(2f|5c))win\.ini|=file(:|%3a)(/|%2f){2})") {
        set req.http.x-plone-attack = "query-files";
    }

    # :method or :action in a parameter name makes Zope publish what the
    # parameter names, after the path: /?portal_setup/manage_doImport:method=1
    # and /?:action=acl_users/manage_main.  Plone itself only has buttons with
    # :action in forms, for portlets and content rules.  Blocked, in every
    # parameter but SearchableText: such a marker together with a system object
    # of plone_block_junk_path (the same list),
    # or with a letter, digit or _ URL encoded; and in the whole query string a
    # parameter name with one encoded, which would hide the marker.  Simple
    # scans or atomic groups only: a long query string must not backtrack.
    if (req.http.x-plone-params ~ "(:|%3[aA])(default_)?(method|action)(=|&|$|:|%3[aA])" &&
        (req.http.x-plone-params ~ "(^|[&=/:]|%2[fF]|%3[aAdD])(portal_[A-Za-z0-9_]+|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(_[A-Za-z0-9_]+)?)(/|:|=|&|$|%2[fF]|%3[aAdD])" ||
         req.http.x-plone-params ~ "(?i)%(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") ||
        req.http.x-plone-query ~ "(?i)(^|&)(?>[^&=%]*+(%(?!(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f))[^&=%]*+)*+)%(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") {
        set req.http.x-plone-attack = "query-system";
    }
    unset req.http.x-plone-query;
    unset req.http.x-plone-params;

    if (req.http.x-plone-attack) {
        if (plone_allow.get("query:" + regsub(req.url, "\?.*$", "")) != "allow") {
            std.log("block_junk:" + req.http.x-plone-attack);
            return (synth(400, "Bad Request"));
        }
        std.log("block_junk:allowed");
        unset req.http.x-plone-attack;
    }
}

# The rules on req.http.x-plone-path that the allow list can switch off: the
# ones where an editor's content can look like a scan.
sub plone_block_junk_path {
    # Path traversal (also encoded twice, %252e%252e%252f or %252e%252e/), SQL
    # injection after an apostrophe (union select, sleep(8): a Plone id has
    # neither), and characters that are never in the path of a Plone site:
    # double quotes, <>, backslash, {}, |, ^, backtick, encoded control
    # characters (NUL, and line breaks of header injection: %0D%0A), and ==
    # or && from JavaScript cut out of the bundles.  This includes links
    # scraped from the JSON in Volto's pages, with escaped slashes.
    if (req.http.x-plone-path ~ "(?i)(\.|%(25)*2e){2}(/|\\|%(25)*(2f|5c)|$)|etc(/|%(25)*2f)passwd" ||
        req.http.x-plone-path ~ "(?i)('|%27)[^/]{0,40}(union(\+|%20|/\*\*/)+(all(\+|%20)+)?select(\+|%20|\(|%28)|sleep(\(|%28)[0-9])" ||
        req.http.x-plone-path ~ "(?i)[\x22<>\\^`{|}]|%(0[0-9a-f]|1[0-9a-f]|22|3c|3e|5c|5e|60|7b|7c|7d|7f)|==|&&") {
        std.log("block_junk:characters");
        return (synth(400, "Bad Request"));
    }

    # Not a URL at all, but taken for one by crawlers that cut "links" out of
    # CSS, SVG and fonts: SVG path data (M1468 1156q...) and comma separated
    # lists (glyph names, polygon points).
    if (req.http.x-plone-path ~ "(?i)/M-?[0-9]+(\.[0-9]+)?%20-?[0-9]+(\.[0-9]+)?[a-z]" ||
        req.http.x-plone-path ~ "/[^/]*,[^/]*,[^/]*,[^/]*") {
        std.log("block_junk:not-a-url");
        return (synth(404, "Not Found"));
    }

    # Vulnerability scans, anywhere in the site:
    # - a segment starting with a dot (.git, .env, .ssh, .idea, glyph names
    #   like .notdef), except /.well-known/, also with the dot encoded
    #   (/%2Egit/config);
    # - extensions that are never Plone content: server side scripts,
    #   configuration, backups, keys, logs, font glyph variants;
    # - directories and files of other software, and secrets.
    if (req.http.x-plone-path ~ "(?i)/(\.|%2e)(?!well-known(/|$))[^/]" ||
        req.http.x-plone-path ~ "(?i)\.(php[0-9]?|phtml|asp|aspx|asax|asa|axd|jsp|cgi|env|ini|cfg|inc|sql|bak|old|orig|save|swp|ya?ml|toml|lock|tf|tfstate(\.backup)?|tfvars|pem|enc|gradle|properties|log|t?osf|ss[0-9]{2})(/|$)" ||
        req.http.x-plone-path ~ "[^/]~(/|$)" ||
        req.http.x-plone-path ~ "(?i)/(node_modules|phpinfo|cgi-bin|_ignition|@fs|storage/logs|var/log)(/|$)" ||
        req.http.x-plone-path ~ "(?i)/((local_)?settings(_local)?|config|wsgi|manage)\.py$" ||
        req.http.x-plone-path ~ "(?i)/(id_(rsa|dsa|ecdsa|ed25519)|master\.key|secret_token\.rb|(aws-)?credentials(\.[a-z]+)?|appsettings\.[^/]*\.json|postman(_collection)?\.json)$") {
        std.log("block_junk:scan");
        return (synth(404, "Not Found"));
    }

    # The same, only in the root of the site: here they are scans, deeper in
    # the site they may be files that editors uploaded.  And paths that
    # scanners ask for, of software that is not known (other software is in
    # plone_detect_software).
    if (req.http.x-plone-path ~ "(?i)^/([^/]*\.(zip|tar|tgz|tar\.gz|rar|7z|py|rb|md|key|crt|db|sqlite3?|config)|(package(-lock)?|composer|tsconfig|jsconfig|angular|vercel|railway|settings|secrets|mix-manifest|appsettings|firebase|app|config)\.json|[^/]*\.config\.(js|ts|mjs|cjs)|(make|rake|cap|gem|pip|proc|vagrant|gulp|grunt|jenkins|brew|docker)file(\.lock|\.js)?|(crossdomain|clientaccesspolicy|phpunit|pom)\.xml|(requirements|build|env|wp-config)\.txt|(client_secrets|auth)\.json|(env|__env|env-config|aws-exports|config)\.js|main\.dart\.js|firebase-messaging-sw\.js|direnv|consul\.kv|env|hnap1|_debugbar)$" ||
        req.http.x-plone-path ~ "(?i)^/(odinhttpcall|config/[^/]*\.json$|evox/)") {
        std.log("block_junk:scan-root");
        return (synth(404, "Not Found"));
    }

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
    if (req.http.x-plone-path ~ "/(portal_[A-Za-z0-9_]+|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(_[A-Za-z0-9_]+)?)(/|$)" &&
        req.http.x-plone-path !~ "^(/ClassicUI)?/(acl_users/credentials_cookie_auth/require_login|portal_actions/[^/]+/[^/]+/@@action-form|portal_registry(/(@@)?(configuration_registry|configuration_registry_export_xml|delete-record)|/edit/[^/]+)?)$" &&
        req.url !~ "^(/ClassicUI)?/error_log/getLogEntryAsText\?id=[0-9.]+$") {
        std.log("block_junk:system");
        return (synth(404, "Not Found"));
    }

    # Letters, digits and _ URL encoded.  Browsers, Plone and Volto never
    # encode them, and Zope decodes them: /%70ortal_skins is /portal_skins.
    if (req.http.x-plone-path ~ "(?i)%(3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") {
        std.log("block_junk:encoded");
        return (synth(400, "Bad Request"));
    }
}

# Only requests that go to Plone count, cache hits are cheap, so Varnish
# keeps absorbing peaks.  100 requests per 10s per client: in production
# logs that only hit scrapers and scanners.  Requests with a login cookie or
# Authorization get 300, for several editors behind one office address
# (a client can send a fake cookie too, so 300 is the real ceiling).
# Rejected requests are logged, see them with:
#   varnishlog -g request -q 'VCL_Log:ratelimit'
sub plone_ratelimit {
    if (req.http.Cookie ~ "(^|;\s*)(__ac|auth_token)=" || req.http.Authorization) {
        if (vsthrottle.is_denied("auth:" + req.http.x-client-ip, 300, 10s)) {
            std.log("ratelimit:" + req.http.x-client-ip);
            return (synth(429, "Too Many Requests"));
        }
    } elseif (vsthrottle.is_denied("client:" + req.http.x-client-ip, 100, 10s)) {
        std.log("ratelimit:" + req.http.x-client-ip);
        return (synth(429, "Too Many Requests"));
    }
}
