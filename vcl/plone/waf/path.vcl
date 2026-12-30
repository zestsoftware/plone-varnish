# Part of plone/protection.vcl, which includes it: the rules on the path,
# for other software and for Plone and Zope.
vcl 4.1;

import var;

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
    } elseif (req.http.x-plone-path ~ "(?i)^/(manager/html|jmx-console)(/|$)|(^|/)(web|meta)-inf(/|$)") {
        # Also WEB-INF and META-INF anywhere: the configuration of a Java web
        # application (web.xml, context.xml), with its database passwords.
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
    } elseif (req.http.x-plone-path ~ "(?i)^/debug/(pprof(/|$)|vars/?$)") {
        # The debug endpoints of Go: pprof, and expvar at /debug/vars.
        set req.http.x-plone-software = "pprof";
    } elseif (req.http.x-plone-path ~ "(?i)^/redfish/v1(/|$)") {
        # Redfish, the API of server management controllers (iDRAC, iLO).
        # The word redfish only with /v1 below it.
        set req.http.x-plone-software = "redfish";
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
    } elseif (req.http.x-plone-path ~ "(?i)^/(actuator|heapdump|config-server)(/|$)") {
        # Also Spring Cloud Config, which serves the configuration of other
        # services with their secrets.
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
    # - backup archives in folders (/backup/backup.zip, /old/site.tar.gz) and
    #   backups of All-in-One WP Migration (.wpress);
    # - key and credential files of mail, payment and cloud services
    #   (sendgrid.json, stripe-keys.json, a Google service account, env.json),
    #   private keys below /ssl, /certs or /private, the files of a Node or PHP
    #   project below the root (/app/package.json, /vendor/composer/installed.json)
    #   and the ALFA webshell;
    # - the cloud instance metadata address 169.254.169.254 as a segment, also
    #   encoded (server-side request forgery and open proxy probes for
    #   credentials, CWE-918).
    if (req.http.x-plone-path ~ "(?i)\.(bak|old|orig|save|swp)(/|$)" ||
        req.http.x-plone-path ~ "[^/]~(/|$)" ||
        req.http.x-plone-path ~ "(?i)\.(php[0-9]?|phtml|aspx?|jsp|sql|ya?ml|ini|conf|toml)[._~-][^/]*+/?$" ||
        req.http.x-plone-path ~ "(?i)\.log\.[0-9]++(\.gz)?/?$" ||
        req.http.x-plone-path ~ "(?i)\.wpress/?$|/(backups?|bak|old|tmp|temp|system/temporary)/[^/]{1,60}\.(zip|tar|tgz|tar\.gz|rar|7z|sql)/?$") {
        set req.http.x-plone-waf = "scan attack-lfi CWE-530 CAPEC-87 OAT-014";
    } elseif (req.http.x-plone-path ~ "(?i)/(\.|%2e)(?!well-known(/|$))[^/]" ||
        req.http.x-plone-path ~ "(?i)\.(php[0-9]?|phtml|asp|aspx|asax|asa|axd|jsp|cgi|env|ini|cfg|inc|sql|ya?ml|toml|lock|tf|tfstate(\.backup)?|tfvars(\.json)?|conf|cnf|pem|enc|gradle|properties|log|t?osf|ss[0-9]{2})(/|$)" ||
        req.http.x-plone-path ~ "(?i)/(node_modules|phpinfo|cgi-bin|_ignition|@fs|storage/logs|var/log)(/|$)" ||
        req.http.x-plone-path ~ "(?i)/((local_)?settings(_local)?|config|wsgi|manage)\.py/?$" ||
        req.http.x-plone-path ~ "(?i)/settings/[^/]*\.py/?$" ||
        req.http.x-plone-path ~ "(?i)/(id_(rsa|dsa|ecdsa|ed25519)|master\.key|secret_token\.rb|(aws-)?credentials(\.[a-z]+)?|appsettings(\.[^/]*)?\.json|postman(_collection)?\.json|(db|database)\.(sqlite3?|db)|(production|development|staging|test|oauth-(private|public))\.key|web\.config|htpasswd|kubeconfig|maillog)/?$" ||
        req.http.x-plone-path ~ "(?i)^/kube/config/?$" ||
        req.http.x-plone-path ~ "(?i)/(?:[^/]{0,40}[._-])?(?:secrets?|credentials?|creds|service[_-]?accounts?|services-account|api[_-]?keys?|tokens?|keyfile|keys?|adminsdk|admin-sdk|adc|gcp|gcloud|google(?:-cloud)?-key|vault|sendgrid(?:_keys)?|mailgun|mandrill|postmark|sparkpost|resend|klaviyo|mailchimp|smtp|ses|stripe(?:-keys)?|sftp-config|connectionstrings|mongo|local\.settings|team-provider-info|serverless|wrangler|cloudbuild|ecosystem\.config|deployment-config|client_secret|sa|env)\.json/?$" ||
        req.http.x-plone-path ~ "(?i)/(ssl|certs?|private)/[^/]{1,60}\.key/?$" ||
        req.http.x-plone-path ~ "(?i)/[^/]++/(package(-lock)?|npm-shrinkwrap|bower|vercel|firebase|now)\.json/?$|/(composer/(installed|auth)|docker/config)\.json/?$" ||
        req.http.x-plone-path ~ "(?i)/(alfa_data|alfacgiapi)(/|$)|\.alfa/?$") {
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
    if (req.http.x-plone-path ~ "(?i)^/([^/]*\.(zip|tar|tgz|tar\.gz|rar|7z|py|rb|sh|md|key|crt|db|sqlite3?|config)|(package(-lock)?|npm-shrinkwrap|bower|now|webpack-stats|composer|tsconfig|jsconfig|angular|vercel|railway|settings|secrets|mix-manifest|appsettings|firebase|app|config)\.json|[^/]*\.config\.(js|ts|mjs|cjs)|(make|rake|cap|gem|pip|proc|vagrant|gulp|grunt|jenkins|brew|docker)file(\.lock|\.js)?|(crossdomain|clientaccesspolicy|phpunit|pom)\.xml|(requirements|build|env)\.txt|(client_secrets|auth)\.json|(env|__env|env-config|aws-exports|config|settings)\.js|[^/]*\.js\.map|main\.dart\.js|firebase-messaging-sw\.js|direnv|consul\.kv|env|hnap1)$" ||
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
