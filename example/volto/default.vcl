# default.vcl of a Volto site, used by docker-compose.yml next to it:
#
#     client → Traefik :80 (entrypoint web) → Varnish
#            → Traefik :8000 (entrypoint internal, VirtualHostMonster rewrite)
#            → Volto / Plone
#
# req.url is the public path of the site: Traefik adds the VirtualHostMonster
# path only on the way back, on its internal entrypoint.  That entrypoint is
# not published, so only Varnish (and other containers) can reach Plone
# through it.
#
# What is left here is specific to the site: backend, ACLs, and the order of
# the calls.  Site specific rules (redirects, extra blocks) go in vcl_recv
# after plone_block_junk and before plone_recv, which returns: nothing after
# it runs.
vcl 4.1;

include "plone/client.vcl";
include "plone/protection.vcl";
include "plone/caching.vcl";
include "plone/volto.vcl";
include "plone/unavailable.vcl";

import std;

# Twice the same Traefik, once per probe: is Plone up, is Volto up?  Traefik
# routes the request; site_backend picks the backend whose health counts for
# it.  plone/caching.vcl asks std.healthy(req.backend_hint) whether an expired
# page may be served for longer than a minute: while that backend is down,
# for the stale-if-error of the page (beresp.grace).
#
# The probes ask /ok of Plone and Volto through Traefik, with a host name that
# only has that route (rt-backend-probe and rt-frontend-probe in
# docker-compose.yml).  Every 2 seconds; 2 misses in a row make it sick (2 of
# the last 3 must answer), 2 answers healthy again: 2 to 4 seconds either way.
backend plone {
    .host = "traefik";
    .port = "8000";
    .connect_timeout = 2s;
    .first_byte_timeout = 300s;
    .between_bytes_timeout = 60s;
    .probe = {
        .request =
            "GET /ok HTTP/1.1"
            "Host: varnish-probe"
            "Connection: close";
        .interval = 2s;
        .timeout = 2s;
        .window = 3;
        .threshold = 2;
        .initial = 2;
    }
}

backend volto {
    .host = "traefik";
    .port = "8000";
    .connect_timeout = 2s;
    .first_byte_timeout = 300s;
    .between_bytes_timeout = 60s;
    .probe = {
        .request =
            "GET /ok HTTP/1.1"
            "Host: varnish-probe-volto"
            "Connection: close";
        .interval = 2s;
        .timeout = 2s;
        .window = 3;
        .threshold = 2;
        .initial = 2;
    }
}

# What a request needs: the REST API and the Classic UI Plone; the build of
# Volto (JavaScript, CSS, icons) Volto; a page both, Volto renders it with
# the REST API.  For a page the one that is down counts, if one is.
sub site_backend {
    if (req.url ~ "^/(\+\+api\+\+|ClassicUI)(/|\?|$)") {
        set req.backend_hint = plone;
    } elseif (req.url ~ "^/(static/|favicon\.ico|icon\.svg|site\.webmanifest|apple-touch-icon)") {
        set req.backend_hint = volto;
    } elseif (!std.healthy(plone)) {
        set req.backend_hint = plone;
    } else {
        set req.backend_hint = volto;
    }
}

# The proxies between the client and Varnish: here only Traefik, at its fixed
# address in docker-compose.yml.  With a load balancer in front of Traefik,
# add its addresses here, to the trustedIPs of Traefik's web entrypoint, and
# a second call to plone_strip_proxy below.
acl plone_proxies {
    "172.31.231.10";
}

sub plone_strip_proxies {
    # Traefik.
    call plone_strip_proxy;
}

# The containers of the stack, which send PURGE and BAN directly.
acl plone_purge {
    "localhost";
    "172.31.231.0"/24;
}

# What happens to an endpoint of the REST API that your site or an add-on
# adds: "basic" lets it through, "strict" gives a 404 until it is in the
# allow list.  See docs/docs/how-to-guides/strict-waf.md.
#
# Access to /ClassicUI, the Classic UI of Plone: "block" (a 404) or "allow".
# The ZMI and Plone's tools stay blocked either way.
#
# The biggest form or JSON body of the API that Varnish reads (and checks) in
# a request body; a bigger one gets a 413.  Volto sends uploads as JSON: set
# the biggest file that editors upload, plus a third (base64).
sub vcl_init {
    var.global_set("plone_waf_policy", "basic");
    var.global_set("plone_classic_ui", "block");
    var.global_set("plone_body_limit", "10MB");
}

sub vcl_recv {
    call site_backend;
    call plone_detect_client_ip;
    # Blocked requests log their rule (VCL_Log waf:<rule>).  For a false
    # positive, add the path to /etc/varnish/allow/plone.rules (mount a
    # directory there): picked up within 10s, no reload.  See
    # docs/docs/how-to-guides/false-positives.md.
    call plone_block_junk;
    call plone_volto_recv;
    call plone_recv;
}

sub vcl_miss {
    call plone_ratelimit;
}

sub vcl_pass {
    call plone_ratelimit;
}

sub vcl_pipe {
    call plone_forward_client_ip;
}

sub vcl_backend_fetch {
    call plone_forward_client_ip;
}

sub vcl_backend_response {
    call plone_volto_backend_response;
    call plone_backend_response;
}

sub vcl_deliver {
    call plone_deliver;
}

sub vcl_backend_error {
    call plone_unavailable_backend_error;
}

sub vcl_synth {
    call plone_unavailable_synth;
    call plone_synth;
}
