# Part of plone/protection.vcl, which includes it: the rate limits.
vcl 4.1;

import var;
import vsthrottle;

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
