# The client address, from X-Forwarded-For (protection against IP spoofing),
# who may PURGE or BAN (access control), and headers that only our own services
# may send.
#
#     include "plone/client.vcl";
#
# The including VCL defines:
#
#     # The proxies between the client and Varnish, and nothing else:
#     # visitors on an internal network have private addresses too.
#     acl plone_proxies { "10.0.1.0"/24; }
#
#     # Once for each proxy hop between the client and Varnish.
#     sub plone_strip_proxies { call plone_strip_proxy; }
#
#     # The addresses that may send PURGE and BAN directly to Varnish.
#     acl plone_purge { "localhost"; "10.0.0.0"/8; }
#
# and calls plone_detect_client_ip first thing in vcl_recv, and
# plone_forward_client_ip in vcl_backend_fetch.
vcl 4.1;

import std;
import var;

# Sets req.http.x-client-ip.
#
# Protection against IP spoofing with a forged X-Forwarded-For (use of a less
# trusted source, CWE-348).
#
# Every proxy appends the address its connection came from to
# X-Forwarded-For, and Varnish appends client.ip itself before vcl_recv.  So
# the right end was written by our own proxies, and everything left of the
# client was sent by the client and cannot be trusted.  plone_strip_proxies
# removes our own hops from the right, by position and only if they are in
# plone_proxies, and the rightmost address left is the client.  Without a
# proxy in front (a local stack) only proxies remain, and the leftmost of
# them is used.
sub plone_detect_client_ip {
    set req.http.x-client-ip = req.http.X-Forwarded-For;
    call plone_strip_proxies;
    set req.http.x-client-ip = regsub(req.http.x-client-ip, "^.*,\s*", "");
    # The client for the rate limits of protection.vcl: its address, or for
    # IPv6 its network, a /64, which is one household or office with many
    # addresses.  The first four groups, when the address writes them all;
    # with :: among them (or IPv4 in IPv6, ::ffff:192.0.2.1) the whole
    # address.
    set req.http.x-client-key = req.http.x-client-ip;
    if (req.http.x-client-ip ~ "^[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){3}:[0-9a-fA-F:]+$") {
        set req.http.x-client-key = regsub(req.http.x-client-ip,
            "^([0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){3}):.*$", "\1::/64");
    }

    # Header sanitization, against resource exhaustion (CWE-770).
    # The trace of Sentry in Volto and Plone.  A sentry-trace that ends in -1
    # forces a trace, and a profile, of the request whatever the sample rate:
    # a visitor could use up the Sentry quota.  Only a direct request of our
    # own services keeps it (see plone_purge_allowed).
    if (!client.ip ~ plone_purge || req.http.X-Forwarded-For ~ ",") {
        unset req.http.sentry-trace;
        unset req.http.baggage;
    }
}

# Removes the rightmost address of x-client-ip if it is one of plone_proxies,
# and at least one address stays.
sub plone_strip_proxy {
    if (req.http.x-client-ip ~ "," &&
        std.ip(regsub(req.http.x-client-ip, "^.*,\s*", ""), std.ip("0.0.0.0", client.ip)) ~ plone_proxies) {
        set req.http.x-client-ip = regsub(req.http.x-client-ip, "\s*,[^,]*$", "");
    }
}

# IP spoofing protection for the backend (CWE-348).
# Passes on only the client found by plone_detect_client_ip, not the
# X-Forwarded-For the client sent: Traefik, Volto and Plone read the
# leftmost address, which a client can forge.
sub plone_forward_client_ip {
    set bereq.http.X-Forwarded-For = bereq.http.x-client-ip;
    unset bereq.http.x-client-ip;
    unset bereq.http.x-client-key;
}

# Access control for cache invalidation: an IP allowlist (the ACL plone_purge).
# Call before handling PURGE and BAN.
#
# Requests from outside come through a proxy, from an address in the
# network of the stack, so plone_purge alone does not do.  A request through
# a proxy always has more than one address in X-Forwarded-For (the proxy's
# and the one Varnish appended); a direct request has only client.ip.
sub plone_purge_allowed {
    if (!client.ip ~ plone_purge || req.http.X-Forwarded-For ~ ",") {
        return (synth(405, "This IP is not allowed to send PURGE or BAN requests."));
    }
}

# A rate limit of plone_ratelimit (protection.vcl) and plone_deliver
# (caching.vcl): how many requests in how much time, "<number>/<period>"
# (60/1h, 10/1m, 100/10s).  A site sets another in its own vcl_init:
#
#     sub vcl_init {
#         var.global_set("plone_ratelimit_form", "200/1h");
#     }
#
# Without one the default below applies, and also with a value that is not
# a number from 1 and a period, with a VCL_Log line that says so.  In: var
# plone_ratelimit, the name of the limit.  Out: var plone_ratelimit_limit
# (an INT) and plone_ratelimit_period (a DURATION).
sub plone_ratelimit_setting {
    if (var.get("plone_ratelimit") == "client") {
        var.set("plone_ratelimit_default", "100/10s");
    } elseif (var.get("plone_ratelimit") == "auth") {
        var.set("plone_ratelimit_default", "300/10s");
    } elseif (var.get("plone_ratelimit") == "login") {
        var.set("plone_ratelimit_default", "10/1m");
    } elseif (var.get("plone_ratelimit") == "mail") {
        var.set("plone_ratelimit_default", "20/1h");
    } elseif (var.get("plone_ratelimit") == "form") {
        var.set("plone_ratelimit_default", "60/1h");
    } elseif (var.get("plone_ratelimit") == "users") {
        var.set("plone_ratelimit_default", "20/1h");
    } elseif (var.get("plone_ratelimit") == "comments") {
        var.set("plone_ratelimit_default", "60/1h");
    } elseif (var.get("plone_ratelimit") == "search") {
        var.set("plone_ratelimit_default", "30/1m");
    }
    var.set("plone_ratelimit_value", var.global_get("plone_ratelimit_" + var.get("plone_ratelimit")));
    if (var.get("plone_ratelimit_value") !~ "^\s*[1-9][0-9]{0,8}\s*/\s*[0-9]+(\.[0-9]+)?(ms|s|m|h|d|w|y)\s*$") {
        if (var.get("plone_ratelimit_value") ~ ".") {
            std.log("ratelimit-setting: plone_ratelimit_" + var.get("plone_ratelimit") +
                " is not <number>/<period>, so " + var.get("plone_ratelimit_default"));
        }
        var.set("plone_ratelimit_value", var.get("plone_ratelimit_default"));
    }
    var.set_int("plone_ratelimit_limit",
        std.integer(regsub(var.get("plone_ratelimit_value"), "^\s*([0-9]+).*$", "\1"), 1));
    var.set_duration("plone_ratelimit_period",
        std.duration(regsub(var.get("plone_ratelimit_value"), "^[^/]*/\s*(\S+)\s*$", "\1"), 1s));
}
