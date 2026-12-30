# Part of plone/protection.vcl, which includes it: no logins on the public
# site, for a site where editors log in internally or over a VPN only.
vcl 4.1;

import bodyaccess;
import std;
import var;

# Attack surface reduction (OAT-007 Credential Cracking, OAT-008 Credential
# Stuffing): every way that Plone and Zope take a password or a session is
# closed.  The setting plone_allow_login_from, in the site's own vcl_init,
# names where logins still work:
#
#     sub vcl_init {
#         var.global_set("plone_allow_login_from", "internal");
#     }
#
#     public    (or nothing) everywhere, as without this rule
#     internal  only straight to Varnish: not through a proxy, a request
#               from one of plone_proxies or with more than one address in
#               X-Forwarded-For (as in plone_purge_allowed).  Varnish doesn't
#               check where a direct request comes from: the firewall
#               limits its port to the internal network and the VPN.
#     backend   only on Plone itself, around Varnish: none through Varnish
#
# Any other value is backend, with a VCL_Log line that says so: a typo
# closes the logins rather than open them.  Case doesn't matter.
#
# Called by plone_block_junk, after plone_block_junk_body (x-plone-login).
# A path with a letter or digit URL encoded (/log%69n) is already refused
# there (waf:encoded).
sub plone_block_login {
    if (var.global_get("plone_allow_login_from") ~ "(?i)^\s*(public\s*)?$") {
        return;
    }
    if (var.global_get("plone_allow_login_from") ~ "(?i)^\s*internal\s*$") {
        if (!(client.ip ~ plone_proxies) && req.http.X-Forwarded-For !~ ",") {
            return;
        }
    } elseif (var.global_get("plone_allow_login_from") !~ "(?i)^\s*backend\s*$") {
        std.log("login-setting: plone_allow_login_from is not public, internal or backend, so backend");
    }

    # The login forms of Classic UI (also as a view, @@ or ++view++),
    # password reset and registration, and the login endpoints of the REST
    # API: @login (also of the Zope root), @login-renew, @login-oidc,
    # @login-authomatic, @users/<id>/reset-password, and POST @users
    # (registering).  On any page: Zope finds a view below every page.  And
    # acl_users, where the login of Classic UI, OIDC and SAML returns
    # (credentials_cookie_auth/require_login, oidc/callback, saml/acs).
    # A page of the site with one of these names (/events/register) gets a
    # 404 too, unless the allow list has its path.
    if ((req.url ~ "(?i)^[^?]*/((@|%40){2}|(\+|%2b){2}view(\+|%2b){2})?(login|login_form|login-help|failsafe_login|require_login|mail_password|mail_password_form|passwordreset|pwreset_form|pwreset_finish|register|join_form|new-user|acl_users)(/|\?|$)" ||
         req.url ~ "(?i)^[^?]*/(@|%40)(login(-[a-z]+)?|users/[^/?]+/reset-password)(/|\?|$)" ||
         (req.method == "POST" && req.url ~ "(?i)^[^?]*/(@|%40)users/*(\?|$)")) &&
        plone_allow.get(regsub(req.url, "\?.*$", "")) != "allow") {
        set req.http.x-plone-waf = "login-off OAT-008";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }
    # A password or token on any URL: HTTP authentication (Basic, and the
    # Bearer token of the REST API), __ac_name and __ac_password in the query
    # string or a form (PAS reads them on every page; URL encoded, as
    # %5F%5Fac_name, they are refused before: waf:query-system and
    # waf:body-system), and a login and password in JSON (x-plone-login: the
    # login of plone.restapi reads them from any body).
    if (req.http.Authorization ||
        req.url ~ "[?&]__ac_" ||
        req.http.x-plone-login ||
        (req.method ~ "^(POST|PUT|PATCH|DELETE)$" &&
         (req.http.Transfer-Encoding || std.integer(req.http.Content-Length, 0) > 0) &&
         req.http.Content-Type ~ "(?i)^\s*(multipart/form-data|application/x-www-form-urlencoded|application/x-url-encoded)?\s*(;|$)" &&
         bodyaccess.rematch_req_body("(?:^|&|\bname[ \t]*=[ \t]*\x22?)__ac_") != 0)) {
        set req.http.x-plone-waf = "login-off OAT-008";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    # The login cookies of Classic UI (__ac) and Volto (auth_token) are
    # removed: the visitor is anonymous, and the page comes from the cache.
    if (req.http.Cookie ~ "(^|;)\s*(__ac(_[a-z]+)?|auth_token)=") {
        set req.http.Cookie = regsuball(req.http.Cookie,
            "(^|;)\s*(__ac(_[a-z]+)?|auth_token)=[^;]*", "");
        set req.http.Cookie = regsub(req.http.Cookie, "^[;\s]+", "");
        if (req.http.Cookie == "") {
            unset req.http.Cookie;
        }
    }
}
