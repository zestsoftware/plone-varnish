# What only a Volto site needs, on top of caching.vcl.
#
#     include "plone/caching.vcl";
#     include "plone/volto.vcl";
#
# Call plone_volto_recv in vcl_recv just before plone_recv, and
# plone_volto_backend_response in vcl_backend_response just before
# plone_backend_response.
#
# It assumes the usual routing behind Varnish: /++api++/ and /ClassicUI/ go to
# Plone, everything else to Volto.
vcl 4.1;

import cookie;
import header;
import std;
import var;

sub plone_volto_recv {
    # Attack surface reduction.
    # /ClassicUI, the Classic UI of Plone next to Volto: a 404 unless the site
    # allows it in its own vcl_init, which runs when the VCL is loaded, so no
    # request can change it:
    #
    #     sub vcl_init {
    #         var.global_set("plone_classic_ui", "allow");
    #     }
    #
    # The ZMI and Plone's tools stay blocked below it (plone_block_junk).
    if (req.url ~ "^/ClassicUI(/|\?|$)" &&
        var.global_get("plone_classic_ui") != "allow") {
        # As plone_waf_log in protection.vcl, which this file doesn't need.
        std.log("waf:classic-ui");
        std.log("waf-cwe:CWE-749");
        if (req.http.x-client-ip) {
            std.log("waf-client:" + req.http.x-client-ip);
        }
        return (synth(404, "Not Found"));
    }

    # Volto's build (JavaScript, CSS, fonts, with a hash in the name) is the
    # same for everybody: from the cache, also for logged in users.
    if (req.url ~ "^/static/" && (req.method == "GET" || req.method == "HEAD")) {
        unset req.http.Cookie;
        unset req.http.Authorization;
    }

    # Multilingual sites: the root redirects to a language folder, chosen by
    # the I18N_LANGUAGE cookie only (Volto ignores Accept-Language).  The
    # redirect is cached once for each language of the site: x-plone-language
    # holds the value of the cookie, the cached response varies on it, only
    # the redirect to that language is kept (plone_volto_backend_response),
    # and plone_recv does not pass the request for this cookie.  Volto still
    # gets the cookie.  Any other value (twice, not a language) is passed, as
    # before.
    unset req.http.x-plone-language;
    if (req.url == "/" && req.http.Cookie ~ "(^|;\s*)I18N_LANGUAGE=" &&
        req.http.Cookie !~ "I18N_LANGUAGE=.*I18N_LANGUAGE=") {
        cookie.parse(req.http.Cookie);
        if (cookie.get("I18N_LANGUAGE") ~ "^[a-z]{2}(-[a-z]{2})?$") {
            set req.http.x-plone-language = cookie.get("I18N_LANGUAGE");
        }
    }

    # Multilingual sites: on a path whose first segment is a language
    # (/nl/..., /++api++/nl/...), the URL decides the language, in Volto and in
    # Plone (content language before the cookie).  The I18N_LANGUAGE cookie
    # does not change these pages, so for anonymous visitors it is removed:
    # plone_recv would otherwise pass every request that carries it.
    if (req.http.Cookie ~ "(^|;\s*)I18N_LANGUAGE=" &&
        req.url ~ "^/(\+\+api\+\+/)?[a-z]{2}(-[a-z]{2})?(/|\?|$)" &&
        (req.method == "GET" || req.method == "HEAD") &&
        !req.http.Authorization &&
        req.http.Cookie !~ "(^|;\s*)(__ac(_[a-z]+)?|_ZopeId|auth_token)=") {
        cookie.parse(req.http.Cookie);
        cookie.delete("I18N_LANGUAGE");
        set req.http.Cookie = cookie.get_string();
        if (req.http.Cookie == "") {
            unset req.http.Cookie;
        }
    }
}

sub plone_volto_backend_response {
    # The root depends on the language cookie (plone_volto_recv), also when it
    # was fetched without one: a visitor without the cookie gets its own
    # cached response.  plone_deliver shows it as Vary: Cookie.
    if (bereq.url == "/") {
        if (beresp.http.Vary) {
            set beresp.http.Vary = beresp.http.Vary + ", X-Plone-Language";
        } else {
            set beresp.http.Vary = "X-Plone-Language";
        }
    }

    # The root with a language cookie is only cached as the redirect to the
    # folder of that language (/nl for I18N_LANGUAGE=nl).  Anything else,
    # such as the redirect for a cookie that is not a language of the site,
    # or the page of a site that is not multilingual, is not kept, as before
    # the cookie got a cached copy: one for each value (any xx or xx-yy)
    # would make a long list of variants of /, which Varnish walks for every
    # visitor of the home page.  Returns: plone_backend_response doesn't run
    # for it.  An error goes on to plone_backend_response, which may serve
    # the stale page.
    if (bereq.url == "/" && bereq.http.x-plone-language &&
        !bereq.uncacheable && beresp.status < 500) {
        set beresp.http.x-plone-language = bereq.http.x-plone-language + " " + beresp.http.Location;
        if (beresp.status != 302 ||
            beresp.http.x-plone-language !~ "^([a-z-]+) (https?://[^/]+)?/\1/?$") {
            unset beresp.http.x-plone-language;
            set beresp.http.X-Cacheable = "NO - not the language of the cookie";
            set beresp.uncacheable = true;
            set beresp.ttl = 0s;
            return (deliver);
        }
        unset beresp.http.x-plone-language;
    }

    # Multilingual sites: Volto sets I18N_LANGUAGE on a page in a language
    # folder to the language of that page.  For anonymous visitors that cookie
    # is removed, so the page can be cached; Volto sets it again in the
    # browser when the visitor navigates or switches language.  Other cookies
    # are kept, and then the page is not cached.
    # The same for the root, whose redirect is cached for each language.
    if (beresp.http.Set-Cookie &&
        (bereq.url == "/" ||
         (bereq.url ~ "^/[a-z]{2}(-[a-z]{2})?(/|\?|$)" &&
          beresp.http.Content-Type ~ "^text/html")) &&
        !bereq.http.Authorization &&
        bereq.http.Cookie !~ "(^|;\s*)(__ac(_[a-z]+)?|_ZopeId|auth_token)=") {
        header.remove(beresp.http.Set-Cookie, "^I18N_LANGUAGE=");
    }

    # The pages that Volto renders on the server have no Cache-Control.  For
    # anonymous visitors they are cached for 30 seconds, served stale for a
    # minute more while Volto renders them again, and banned by a PURGE of
    # their URL like the content they show.  So is the redirect of the root to
    # a language folder.
    if (!bereq.uncacheable &&
        ((beresp.status == 200 && beresp.http.Content-Type ~ "^text/html") ||
         (beresp.status == 302 && bereq.url == "/")) &&
        bereq.url !~ "^/(\+\+api\+\+|ClassicUI)(/|$)" &&
        !beresp.http.Cache-Control && !beresp.http.Set-Cookie) {
        set beresp.http.x-plone-volto = "1";
        set beresp.ttl = 30s;
        set beresp.grace = 60s;
    }
}
