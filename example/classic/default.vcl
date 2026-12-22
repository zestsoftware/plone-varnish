# default.vcl of a Classic UI site, used by docker-compose.yml next to it:
#
#     client → Traefik :80 (entrypoint web) → Varnish
#            → Traefik :8000 (entrypoint internal, VirtualHostMonster rewrite)
#            → Plone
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

backend traefik {
    .host = "traefik";
    .port = "8000";
    .connect_timeout = 2s;
    .first_byte_timeout = 300s;
    .between_bytes_timeout = 60s;
}

# The proxies between the client and Varnish: here only Traefik, at its fixed
# address in docker-compose.yml.  With a load balancer in front of Traefik,
# add its addresses here, to the trustedIPs of Traefik's web entrypoint, and
# a second call to plone_strip_proxy below.
acl plone_proxies {
    "172.31.232.10";
}

sub plone_strip_proxies {
    # Traefik.
    call plone_strip_proxy;
}

# The containers of the stack, which send PURGE and BAN directly.
acl plone_purge {
    "localhost";
    "172.31.232.0"/24;
}

# What happens to an endpoint of the REST API that your site or an add-on
# adds: "basic" lets it through, "strict" gives a 404 until it is in the
# allow list.  See docs/docs/how-to-guides/strict-waf.md.
#
# The biggest upload: Varnish reads a form in the request body (to check it)
# up to this size, and refuses a bigger one with a 413.  Raise it if editors
# upload bigger files.
sub vcl_init {
    var.global_set("plone_waf_policy", "basic");
    var.global_set("plone_body_limit", "10MB");
}

sub vcl_recv {
    set req.backend_hint = traefik;
    call plone_detect_client_ip;
    # Blocked requests log their rule (VCL_Log waf:<rule>).  For a false
    # positive, add the path to /etc/varnish/allow/plone.rules (mount a
    # directory there): picked up within 10s, no reload.  See
    # docs/docs/how-to-guides/false-positives.md.
    call plone_block_junk;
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
    call plone_backend_response;
}

sub vcl_deliver {
    call plone_deliver;
}

sub vcl_synth {
    call plone_synth;
}
