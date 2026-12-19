# While Plone (or Volto) is down: a page that says so instead of the error of
# Varnish, and a JSON error for the REST API that Volto shows in its toast.
#
#     include "plone/unavailable.vcl";
#
# Call plone_unavailable_backend_error in vcl_backend_error, and
# plone_unavailable_synth in vcl_synth before plone_synth.
#
# Down means that a .probe of the backend marked it sick: see
# example/volto/default.vcl.  Expired pages are served first (caching.vcl);
# this is for what Varnish doesn't have.
#
# The page is /etc/varnish/plone/unavailable.html: mount your own there.  The
# messages for the REST API are in English; set them per language in the
# vcl_init of the site, as plain text without quotes or backslashes (they go
# into JSON as they are):
#
#     sub vcl_init {
#         var.global_set("plone_unavailable_read_nl", "De website wordt bijgewerkt. Probeer het over een minuut opnieuw.");
#         var.global_set("plone_unavailable_save_nl", "De website wordt bijgewerkt en kan nu niet opslaan. ...");
#         # For /++api++/ without a language folder; "en" without it.
#         var.global_set("plone_unavailable_language", "nl");
#     }
#
# The language is the first folder after /++api++/ (/++api++/nl/...).
vcl 4.1;

import std;
import var;

# The body for a request that the backend couldn't answer.  Called from the
# client and the backend side: in var plone_unavailable_url and
# plone_unavailable_method, out var plone_unavailable_type and
# plone_unavailable_body.
sub plone_unavailable_body {
    if (var.get("plone_unavailable_url") !~ "^/\+\+api\+\+(/|\?|$)") {
        var.set("plone_unavailable_type", "text/html; charset=utf-8");
        var.set("plone_unavailable_body", std.fileread("/etc/varnish/plone/unavailable.html"));
        return;
    }
    if (var.get("plone_unavailable_url") ~ "^/\+\+api\+\+/[a-z]{2}(-[a-z]{2})?(/|\?|$)") {
        var.set("plone_unavailable_lang", regsub(var.get("plone_unavailable_url"), "^/\+\+api\+\+/([a-z]{2}(-[a-z]{2})?).*$", "\1"));
    } elseif (var.global_get("plone_unavailable_language") ~ ".") {
        var.set("plone_unavailable_lang", var.global_get("plone_unavailable_language"));
    } else {
        var.set("plone_unavailable_lang", "en");
    }
    # A save, or a page that Volto asks for.
    if (var.get("plone_unavailable_method") == "GET" || var.get("plone_unavailable_method") == "HEAD") {
        var.set("plone_unavailable_kind", "read");
    } else {
        var.set("plone_unavailable_kind", "save");
    }
    var.set("plone_unavailable_message", var.global_get("plone_unavailable_" + var.get("plone_unavailable_kind") + "_" + var.get("plone_unavailable_lang")));
    if (var.get("plone_unavailable_message") !~ ".") {
        var.set("plone_unavailable_message", var.global_get("plone_unavailable_" + var.get("plone_unavailable_kind") + "_en"));
    }
    if (var.get("plone_unavailable_message") !~ ".") {
        if (var.get("plone_unavailable_kind") == "read") {
            var.set("plone_unavailable_message", "The website is being updated. Please try again in a minute.");
        } else {
            var.set("plone_unavailable_message", "The website is being updated and cannot save right now. Don't close or reload this tab: your changes only exist here. Click Save again in a minute.");
        }
    }
    var.set("plone_unavailable_type", "application/json");
    var.set("plone_unavailable_body", {"{"type": "ServiceUnavailable", "message": ""} + var.get("plone_unavailable_message") + {"""} + "}");
}

sub plone_unavailable_backend_error {
    # A failed background refresh or forced fetch keeps the stale object:
    # plone_synth then restarts with it allowed.
    if (bereq.is_bgfetch || bereq.http.x-plone-fresh == "1") {
        return (abandon);
    }
    # Never stored, not even for the default grace: it would shadow the stale page.
    set beresp.uncacheable = true;
    set beresp.ttl = 0s;
    set beresp.grace = 0s;
    set beresp.http.Cache-Control = "no-store";
    set beresp.http.Retry-After = "30";
    var.set("plone_unavailable_url", bereq.url);
    var.set("plone_unavailable_method", bereq.method);
    call plone_unavailable_body;
    set beresp.http.Content-Type = var.get("plone_unavailable_type");
    set beresp.body = var.get("plone_unavailable_body");
    return (deliver);
}

sub plone_unavailable_synth {
    # Not a forced fetch that failed: plone_synth restarts that one with the
    # expired page allowed.
    if (resp.status == 503 && req.http.x-plone-fresh != "1") {
        set resp.http.Cache-Control = "no-store";
        set resp.http.Retry-After = "30";
        var.set("plone_unavailable_url", req.url);
        var.set("plone_unavailable_method", req.method);
        call plone_unavailable_body;
        set resp.http.Content-Type = var.get("plone_unavailable_type");
        set resp.body = var.get("plone_unavailable_body");
        return (deliver);
    }
}
