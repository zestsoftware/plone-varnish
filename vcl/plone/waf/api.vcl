# Part of plone/protection.vcl, which includes it: the REST API, its
# endpoints and methods, and the query string and body of its calls.
vcl 4.1;

import std;
import var;

# The REST API of Plone (plone.restapi), on a Volto and a Classic UI site.
# For the endpoints that Volto and the supported add-ons use: only the
# methods, the query and the body that they send, and without a token or
# login cookie only what a visitor uses.  What happens to every other
# endpoint is the policy of the site, set in its own vcl_init:
#
#     sub vcl_init {
#         var.global_set("plone_waf_policy", "strict");
#     }
#
#     basic     (default) endpoints of the site itself and of other add-ons
#               go to Plone, whose permissions decide.  The rules that are not
#               about one endpoint still apply (CSRF, attacks in the query
#               and the body, the rate limits).
#     strict    a positive security model: a 404, unless the endpoint is in
#               the allow list (below).
#
# Any other value is strict, so that a typing error opens nothing.  Views of
# Classic UI (/@@my-view, /my-view) are open with both: without @@ Varnish
# can't tell a view from a page.  Except two views of add-ons that are blocked
# by name (plone_block_junk_path): metrics of collective.prometheus, with
# strict also below a page, and captcha-verify of eea.kitkat.
#
# The endpoints and methods of Volto are recorded from Volto 19 and
# Plone 6.2: tests/record/volto_calls.md.  Also @inherit of plone.restapi,
# which Volto only uses as an expander (?expand=inherit) but add-ons call
# (volto-eea-website-theme, volto-footer), and those of the form block
# (volto-form-block with collective.volto.formsupport): on a site without
# it, Plone answers them with a 404.
#
# An API request, as plone.rest sees it: /++api++ in the path, or JSON in
# Accept.  Its endpoint is the first name in the path with one @ (@search,
# @controlpanels/mail); @@ is a view.  Without one, the content itself, in
# /++api++ only: Classic UI asks JSON of its own views and pages.
#
# With the policy strict, a site with an add-on that has endpoints of its own,
# or with another client of the API, allows them by name in the allow list.
# With basic, such a line can still limit an endpoint:
#
#     ^api:@tus-upload$ -> allow
#
# That allows every method; with methods after "allow:" only those (and
# OPTIONS, and HEAD with GET), others get a 405:
#
#     ^api:@tus-upload$ -> allow:POST,PATCH,HEAD
#
# "allow" also takes requests without a token, as a login endpoint needs.
# An endpoint for editors only takes "allow-token", also with methods: a
# request without a token or login cookie gets a 401, as for Volto's
# endpoints (OPTIONS excepted, the preflight of CORS has no token):
#
#     ^api:@tus-upload$ -> allow-token:POST,PATCH,HEAD
#
# This keeps requests from Plone that it would refuse; its permissions still
# decide.  The token is not checked, only that there is one: a forged one
# gets past the anonymous rule, and Plone refuses it.
sub plone_block_api {
    # Interpretation conflict (CWE-436): plone.rest registers each service as
    # a view named after its method, media type and endpoint
    # (GET_application_json_@search, POST_application_json_ for content),
    # which Zope also publishes by that name: with @@, ++view++, without
    # either, or in :method.  Then the rules below see no endpoint.  Volto
    # and Classic UI never call a service so.  The name starts a segment or
    # a value (a file OUTPUT_text_2024.pdf is no service), and not in what a
    # visitor searches for.  In :action of a form: plone_block_junk_body.
    # The copy without SearchableText only for a URL with such a name
    # anywhere: it doesn't fit in workspace_client for the longest URLs.
    if (req.url ~ "(GET|POST|PUT|PATCH|DELETE|OPTIONS)_(application|text|multipart|\*)_" &&
        regsuball(req.url, "(?i)([?&]SearchableText(?::[a-z][-a-z0-9_]*)*=)[^&]*", "\1") ~
        "(?:(?<![A-Za-z0-9_])|(?<=%40|%2[bBdDfF]|%3[dD]))(GET|POST|PUT|PATCH|DELETE|OPTIONS)_(application|text|multipart|\*)_[a-z0-9.+*-]*_") {
        set req.http.x-plone-waf = "api-service attack-protocol CWE-436";
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }
    if (req.http.x-plone-path !~ "/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|$)" &&
        req.http.Accept !~ "(?i)application/json") {
        return;
    }
    # Cross-site request forgery (CSRF, CWE-352): a change through the API
    # with the login cookie of Classic UI (__ac), which Plone accepts there
    # without a CSRF token, sent by a browser from another site or from
    # another subdomain of this one (Sec-Fetch-Site, set by the browser).
    # SameSite=Lax keeps the cookie from other sites, and a body of JSON
    # needs CORS (plone_block_api_body), but another subdomain is the same
    # site for the cookie, and JSON in Accept with a text/plain body needs
    # no CORS.  For every API request, also a content path without ++api++
    # and an endpoint in the allow list.  Volto sends a token and its
    # requests are same-origin; a request without Sec-Fetch-Site (no
    # browser) passes.
    if (req.method !~ "^(GET|HEAD|OPTIONS)$" &&
        !req.http.Authorization &&
        req.http.Cookie ~ "(^|;\s*)__ac(_[a-z]+)?=" &&
        req.http.Sec-Fetch-Site ~ "^(cross-site|same-site)$") {
        set req.http.x-plone-waf = "api-csrf CWE-352 CAPEC-62";
        call plone_waf_log;
        return (synth(403, "Forbidden"));
    }
    if (req.http.x-plone-path ~ "/(@|%40)(?!@|%40)") {
        set req.http.x-plone-api = regsub(req.http.x-plone-path,
            "^.*?/(?:@|%40)(?!@|%40)([^/]*).*$", "@\1");
    } elseif (req.http.x-plone-path ~ "/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|$)" &&
              req.http.x-plone-path !~ "/(@|%40){2}") {
        set req.http.x-plone-api = "content";
    } else {
        return;
    }
    # In the allow list: every method, or those after "allow:"
    # (allow:POST,PATCH,HEAD).  OPTIONS is always open, HEAD also with GET.
    # "allow-token" the same, with a token or login cookie only.  The
    # methods as "allow-token METHOD ,list," for a regular expression with
    # a backreference, as a regular expression in VCL is a constant.
    set req.http.x-plone-allow = plone_allow.get("api:" + req.http.x-plone-api);
    if (req.http.x-plone-allow ~ "^allow(-token)?(:|$)") {
        if (req.http.x-plone-allow ~ ":") {
            set req.http.x-plone-allow = regsub(req.http.x-plone-allow, "^([^:]*):(.*)$", "\1 " + req.method + " ,\2,");
            if (req.http.x-plone-allow !~ "^[^ ]+ (?:OPTIONS |HEAD .*,GET,|([A-Z]+) .*,\1,)") {
                set req.http.x-plone-waf = "api-method attack-generic CWE-749";
                unset req.http.x-plone-allow;
                unset req.http.x-plone-api;
                call plone_waf_log;
                return (synth(405, "Method Not Allowed"));
            }
        }
        # Missing authentication (CWE-306), as for Volto's endpoints below.
        if (req.http.x-plone-allow ~ "^allow-token" &&
            req.method != "OPTIONS" &&
            !req.http.Authorization &&
            req.http.Cookie !~ "(^|;\s*)(__ac(_[a-z]+)?|auth_token)=") {
            set req.http.x-plone-waf = "api-anonymous CWE-306 OAT-014";
            unset req.http.x-plone-allow;
            unset req.http.x-plone-api;
            call plone_waf_log;
            return (synth(401, "Unauthorized"));
        }
        set req.http.x-plone-waf = "allowed";
        unset req.http.x-plone-allow;
        call plone_waf_log;
        unset req.http.x-plone-api;
        return;
    }
    unset req.http.x-plone-allow;
    # The policy basic: a path without @ is content, or a service of the site
    # without @ in its name (/++api++/my-service).  Varnish can't tell them
    # apart, so not the method, the names in the query and the body are
    # checked, only the values in the query that give a server error, and the
    # batch of a visitor.
    if (req.http.x-plone-api == "content" &&
        var.global_get("plone_waf_policy") ~ "(?i)^(basic)?$") {
        set req.http.x-plone-api = req.method + " content-basic";
        call plone_block_api_anonymous;
        call plone_block_api_query;
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        return;
    }
    # Forced browsing (CWE-425): an endpoint that neither Volto nor a
    # supported add-on uses.
    # Those of the ZMI and Plone's tools in the API (@system, @database,
    # @transactions) are used by Volto's control panels.  The form block:
    # @submit-form, @validate-email-address (collective.volto.otp) and the
    # stored data (@form-data, @form-data-export, @form-data-clear).
    # @hcaptcha: a site's own service with the public key of hCaptcha (from
    # the settings of plone.formwidget.hcaptcha), for a contact form with a
    # captcha, which sends its token along to @email-notification (captcha).
    # @inherit: plone.restapi, the behaviors that a page inherits from the
    # nearest page above it that has them (GET, also for a visitor).
    # Single sign-on in Volto (volto-authomatic): @login-oidc and
    # @logout-oidc of pas.plugins.oidc, @login-authomatic of
    # pas.plugins.authomatic, with the provider after them
    # (@login-oidc/keycloak).  A visitor gets the URL of the provider with a
    # GET, and logs in with a POST of what the provider sent back.
    # collective.taxonomy: @taxonomy and @taxonomySchema, for its control
    # panel in Volto (volto-taxonomy), with a token only.
    # collective.glossary: @glossary_terms and @tooltip_terms, the terms
    # that volto-slate-glossary shows as tooltips, GET, also for a visitor.
    # RedTurtle's site settings that Volto shows on every page (also
    # design-comuni-plone-theme): @dropdown-menu, @secondary-menu,
    # @social-links and @subfooter of collective.volto.*, GET, also for a
    # visitor.  collective.bookmarks: @bookmarks (the list) and @bookmark
    # (GET, create with PUT or POST, DELETE), from Classic UI (login
    # cookie) and volto-bookmarks (token); not for a visitor.
    # collective.bbcodesnippets: @bbcodesnippets_enabled, the snippets for
    # its menu in TinyMCE in Classic UI, GET, not for a visitor.
    # collective.imageeditor (volto-image-editor): @image-editor-settings
    # (GET) and @remove-background (POST of an image), not for a visitor.
    # The add-ons of the EEA, as their Volto add-ons call them.  For a
    # visitor too: @connector-data (POST, the data of charts and tables,
    # eea.api.dataconnector), @visualization (eea.plotly), @banner
    # (eea.banner), @captchakey and @captchaverify (POST, the captcha of
    # the helpdesk form, eea.kitkat), @header-settings and @genai-settings
    # (public settings, on every page), and @eea.versions (newer versions
    # of a page).  For editors: @image-metadata,
    # @image-metadata-regenerate and @image-alt (POST, eea.genai.summary),
    # @plotly_settings, @zotero, @geolocation and @geodata, and
    # @workflow.progress.  For the Manager: @redirects (GET, POST,
    # DELETE), @redirects-import (POST of a CSV file) and
    # @redirects-statistics of eea.api.redirector.
    if (req.http.x-plone-api !~ "^(content|@(actions|addons|aliases|banner|bbcodesnippets_enabled|blocks-schema|blocktypes|bookmark|bookmarks|breadcrumbs|captchakey|captchaverify|comments|connector-data|content-rules|contextnavigation|controlpanels|copy|database|dropdown-menu|eea\.versions|email-notification|form-data|form-data-clear|form-data-export|genai-settings|geodata|geolocation|glossary_terms|groups|hcaptcha|header-settings|history|image-alt|image-editor-settings|image-metadata|image-metadata-regenerate|inherit|linkintegrity|lock|login|login-authomatic|login-oidc|login-renew|logout|logout-oidc|move|navigation|navroot|plotly_settings|querystring|querystring-search|redirects|redirects-import|redirects-statistics|relations|remove-background|roles|search|secondary-menu|sharing|site|social-links|sources|subfooter|submit-form|system|taxonomy|taxonomySchema|tooltip_terms|transactions|translation-locator|translations|types|upgrade|users|userschema|validate-email-address|visualization|vocabularies|workflow|workflow\.progress|workingcopy|zotero))$") {
        # With the policy basic, Plone answers it.
        if (req.http.x-plone-api ~ "^@" &&
            var.global_get("plone_waf_policy") ~ "(?i)^(basic)?$") {
            unset req.http.x-plone-api;
            return;
        }
        set req.http.x-plone-waf = "api-endpoint CWE-425 CAPEC-87 OAT-014";
        unset req.http.x-plone-api;
        call plone_waf_log;
        return (synth(404, "Not Found"));
    }
    # Method enforcement (allowlist of methods per endpoint, CWE-749).
    # HEAD is a GET; OPTIONS is the preflight of CORS, for every endpoint.
    set req.http.x-plone-api = regsub(req.method, "^HEAD$", "GET") + " " + req.http.x-plone-api;
    if (req.http.x-plone-api !~ "^(OPTIONS .*|GET (content|@(actions|addons|aliases|banner|bbcodesnippets_enabled|blocks-schema|blocktypes|bookmark|bookmarks|breadcrumbs|captchakey|comments|content-rules|contextnavigation|controlpanels|database|dropdown-menu|eea\.versions|form-data|form-data-export|genai-settings|geodata|geolocation|glossary_terms|groups|hcaptcha|header-settings|history|image-editor-settings|inherit|linkintegrity|login|login-authomatic|login-oidc|logout-oidc|navigation|navroot|plotly_settings|querystring|querystring-search|redirects|redirects-statistics|relations|roles|search|secondary-menu|sharing|site|social-links|sources|subfooter|system|taxonomy|taxonomySchema|tooltip_terms|transactions|translation-locator|types|upgrade|users|userschema|visualization|vocabularies|workflow|workflow\.progress|zotero))|POST (content|@(addons|aliases|bookmark|captchaverify|comments|connector-data|content-rules|controlpanels|copy|email-notification|groups|image-alt|image-metadata|image-metadata-regenerate|lock|login|login-authomatic|login-oidc|login-renew|logout|move|querystring-search|redirects|redirects-import|relations|remove-background|sharing|submit-form|taxonomy|translations|upgrade|users|validate-email-address|workflow|workingcopy))|PATCH (content|@(comments|content-rules|controlpanels|groups|history|taxonomy|transactions|types|users|workingcopy))|PUT @(bookmark|types)|DELETE (content|@(aliases|bookmark|comments|content-rules|controlpanels|form-data-clear|groups|lock|redirects|relations|taxonomy|translations|users|workingcopy)))$") {
        set req.http.x-plone-waf = "api-method attack-generic CWE-749";
        unset req.http.x-plone-api;
        call plone_waf_log;
        return (synth(405, "Method Not Allowed"));
    }
    # Missing authentication (CWE-306), attack surface reduction: what a
    # visitor sends without logging in.  Everything else needs a token
    # (Authorization, or the auth_token cookie of Volto) or the login cookie
    # of Classic UI.
    call plone_block_api_anonymous;
    if (req.http.x-plone-anonymous &&
        req.http.x-plone-api !~ "^(OPTIONS .*|GET (content|@(actions|banner|breadcrumbs|captchakey|comments|contextnavigation|dropdown-menu|eea\.versions|genai-settings|glossary_terms|hcaptcha|header-settings|inherit|login|login-authomatic|login-oidc|logout-oidc|navigation|navroot|querystring|querystring-search|search|secondary-menu|site|social-links|subfooter|tooltip_terms|userschema|visualization|vocabularies))|POST @(captchaverify|comments|connector-data|email-notification|login|login-authomatic|login-oidc|querystring-search|submit-form|users|validate-email-address))$") {
        set req.http.x-plone-waf = "api-anonymous CWE-306 OAT-014";
        unset req.http.x-plone-api;
        call plone_waf_log;
        return (synth(401, "Unauthorized"));
    }
    call plone_block_api_query;
    call plone_block_api_body;
    unset req.http.x-plone-api;
    unset req.http.x-plone-anonymous;
}

# Sets x-plone-anonymous for a request without a token or login cookie.
sub plone_block_api_anonymous {
    unset req.http.x-plone-anonymous;
    if (!req.http.Authorization &&
        req.http.Cookie !~ "(^|;\s*)(__ac(_[a-z]+)?|auth_token)=") {
        set req.http.x-plone-anonymous = "1";
    }
}

# The query string of a call of plone_block_api (input validation, CWE-20):
# for each endpoint the names of the parameters that Volto sends, from its
# source and the recording.  Not for @search, @vocabularies, @sources,
# @sharing and @groups: Volto puts what a visitor or editor types in their
# query string without encoding it, so "tom & jerry" in the search box sends
# a parameter " jerry*"; and @search takes the name of any index, as Volto's
# search page passes on the query string of its own URL.  Then the values of the
# parameters that Plone reads as a number, a choice or a name.
sub plone_block_api_query {
    # Not the preflight of CORS (OPTIONS), which a browser sends to the URL of
    # the request, query string included: plone.rest answers it without the
    # service.
    if (req.url !~ "\?" || req.method == "OPTIONS") {
        return;
    }
    # "&name=value&name2" for the rules below: a name is each "&" with what
    # follows, up to "=", "&" or the end.
    # A : URL encoded in a name is a : for Zope, and for the rules below
    # (b_size%3Aint is b_size:int): plone.restapi writes the links of its
    # batching so (Python's urlencode), metadata_fields%3Alist=x for
    # metadata_fields:list=x.  The first %3A of each name per pass, as long
    # as no other encoded character comes before it; what is left gets the
    # 400 below.  In one set: each set copies the query string to the
    # workspace once more, 8 kB for the longest URL (url-length).
    set req.http.x-plone-query = regsuball(regsuball(regsuball(
        regsub(req.url, "^[^?]*\?", "&"),
        "(?i)(&[^&=%]*)%3a", "\1:"),
        "(?i)(&[^&=%]*)%3a", "\1:"),
        "(?i)(&[^&=%]*)%3a", "\1:");
    if (req.http.x-plone-query ~ "(?i)&[^&=]*%(3[0-9a]|[46][1-9a-f]|[57][0-9a]|5f|2[de])") {
        # A letter, digit, _, ., : or - URL encoded in a name, which would
        # hide it from the rules below (b%5Fsize).  Browsers and Volto never
        # encode them; a : that is still encoded is in a name with more than
        # three, or after another encoded character.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-api ~ " @querystring-search$" &&
              req.http.x-plone-query ~ "(?i)&query=[^&]*%25[0-9a-f]{2}") {
        # Encoding abuse (CWE-174): plone.restapi decodes the query of GET
        # @querystring-search once more than Zope, so %2561 is a letter that
        # the rules don't see (%2561llowedRolesAndUsers, a b_size in
        # %2522).  Volto never encodes it twice; a % that a visitor types
        # and two hex digits (100%41) change in Plone anyway.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-query ~ "&(b_size|fullobjects)[:.]") {
        # A converter or record of Zope (b_size:int=100000,
        # fullobjects.x:record=1), which the rules on the values below don't
        # expect (b_start:int has a rule of its own, in
        # plone_block_junk).  Volto never sends one to the API.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-query ~ "&b_size(=|&|$).*&b_size(=|&|$)") {
        # b_size twice: a list, and a server error in Plone.
        set req.http.x-plone-waf = "api-query CWE-20";
    } elseif (req.http.x-plone-api ~ " content-basic$") {
        # The policy basic: any name, for a service of the site itself.
    } elseif (req.http.x-plone-api ~ "^GET (content|@history)$") {
        if (req.http.x-plone-query ~ "&(?!(b_size|b_start|fullobjects|expand(\.[A-Za-z_]+\.[A-Za-z_]+)?)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @(search|vocabularies|sources|sharing|groups)$") {
    } elseif (req.http.x-plone-api ~ "^GET @navigation$") {
        if (req.http.x-plone-query ~ "&(?!expand\.navigation\.depth(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @contextnavigation$") {
        if (req.http.x-plone-query ~ "&(?!expand\.contextnavigation\.[A-Za-z_]+(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @(comments|aliases)$") {
        if (req.http.x-plone-query ~ "&(?!(b_size|b_start|q|manual|datetime|start|end)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @users$") {
        if (req.http.x-plone-query ~ "&(?!(query|search|limit|groups-filter:list)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @relations$") {
        if (req.http.x-plone-query ~ "&(?!(relation|onlyBroken|source|target|query_source|query_target)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @(translation-locator|linkintegrity|blocktypes|querystring-search)$") {
        if (req.http.x-plone-query ~ "&(?!(target_language|uids|path|query)(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @form-data(-export)?$") {
        if (req.http.x-plone-query ~ "&(?!block_id(=|&|$))[^&]") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @login-authomatic$") {
        # The public URL of the site, which pas.plugins.authomatic sends the
        # provider back to; once, as for b_size.
        if (req.http.x-plone-query ~ "&(?!publicUrl(=|&|$))[^&]" ||
            req.http.x-plone-query ~ "&publicUrl(=|&|$).*&publicUrl(=|&|$)") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @banner$") {
        # eea.banner: development, from a development build of Volto.
        if (req.http.x-plone-query ~ "&(?!development(=|&|$))[^&]" ||
            req.http.x-plone-query ~ "&development(=|&|$).*&development(=|&|$)" ||
            req.http.x-plone-query ~ "&development=(?!(true|false|1|0)?(&|$))") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @redirects(-statistics)?$") {
        # eea.api.redirector: what is typed in the search box (q, not
        # encoded, as for @aliases), the batch, and where to search.
        if ((req.http.x-plone-api ~ " @redirects$" &&
             req.http.x-plone-query ~ "&(?!(q|b_size|b_start|search_scope)(=|&|$))[^&]") ||
            (req.http.x-plone-api ~ " @redirects-statistics$" &&
             req.http.x-plone-query ~ "&(?!q(=|&|$))[^&]") ||
            req.http.x-plone-query ~ "&search_scope=(?!(old_url|new_url|both)(&|$))") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @bookmarks?$") {
        # collective.bookmarks: the group, and the page (uid) of one
        # bookmark; each once, as a list is a server error.  Not owner:
        # collective.bookmarks takes it from anyone, also from a user who
        # is logged in, and so shows the bookmarks of someone else.
        if (req.http.x-plone-query ~ "&(?!(group|uid)(=|&|$))[^&]" ||
            (req.http.x-plone-api ~ " @bookmarks$" && req.http.x-plone-query ~ "&uid(=|&|$)") ||
            req.http.x-plone-query ~ "&group(=|&|$).*&group(=|&|$)" ||
            req.http.x-plone-query ~ "&uid(=|&|$).*&uid(=|&|$)") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-api ~ "^GET @inherit$") {
        # Only the names of the behaviors, separated by commas, once:
        # plone.restapi splits the value at the commas, and the parameter
        # twice is a list for Zope, a server error.
        if (req.http.x-plone-query ~ "&(?!expand\.inherit\.behaviors(=|&|$))[^&]" ||
            req.http.x-plone-query ~ "&expand\.inherit\.behaviors(=|&|$).*&expand\.inherit\.behaviors(=|&|$)" ||
            req.http.x-plone-query ~ "&expand\.inherit\.behaviors=(?!([A-Za-z0-9_.-]+((,|%2[cC])[A-Za-z0-9_.-]+)*)?(&|$))") {
            set req.http.x-plone-waf = "api-query CWE-20";
        }
    } elseif (req.http.x-plone-query ~ "&[^&]") {
        # The others have no parameters, and so has every POST, PUT, PATCH
        # and DELETE.
        set req.http.x-plone-waf = "api-query CWE-20";
    }
    # The values that Plone reads as a number, a choice, a flag, names or UIDs.
    if (req.http.x-plone-waf) {
    } elseif (req.http.x-plone-query ~ "&b_size=(?!(-?[0-9]{1,12})?(&|$))" ||
              # -1, all, only for @vocabularies and @sources, as Volto sends
              # it; elsewhere a server error in Plone (@search).
              (req.http.x-plone-query ~ "&b_size=-" &&
               req.http.x-plone-api !~ " @(vocabularies|sources)$") ||
              req.http.x-plone-query ~ "&(b_start|limit|sort_limit|path\.depth|expand\.navigation\.depth|expand\.contextnavigation\.(bottom|top)Level)=(?![0-9]{1,9}(&|$))" ||
              req.http.x-plone-query ~ "&sort_order=(?!(ascending|descending|reverse)(&|$))" ||
              req.http.x-plone-query ~ "&(fullobjects|show_inactive|use_site_search_settings|onlyBroken|expand\.contextnavigation\.includeTop)=(?!(true|false|1|0)?(&|$))" ||
              req.http.x-plone-query ~ "&metadata_fields(:list)?=(?![A-Za-z0-9_]+(&|$))" ||
              req.http.x-plone-query ~ "&uids(:list)?=(?![0-9a-f]{32}(&|$))" ||
              req.http.x-plone-query ~ "&expand=(?![A-Za-z0-9_-]+(%2[cC][A-Za-z0-9_-]+|,[A-Za-z0-9_-]+)*(&|$))") {
        set req.http.x-plone-waf = "api-query CWE-20";
    }
    # Resource exhaustion (CWE-770): for a visitor, at most 1000 items at a
    # time, and no full objects in a search (Volto sends 25 or 50 to them,
    # and fullobjects only in listings, through @querystring-search).
    elseif (req.http.x-plone-anonymous &&
            (req.http.x-plone-query ~ "&b_size=0*([1-9][0-9]{4,}|[2-9][0-9]{3}|1(?!000(&|$))[0-9]{3})" ||
             # In the JSON of the query of GET @querystring-search, which
             # plone.restapi uses as the body: 0 to 1000 only.
             (req.http.x-plone-api ~ " @querystring-search$" &&
              req.http.x-plone-query ~ "(?i)&query=[^&]*b_size(?<=%22b_size|\x22b_size)(%22|\x22)(?:%20|\+|%09|%0a|%0d)*+(%3a|:)(?:%20|\+|%09|%0a|%0d)*+(?!(%22|\x22)?0*([0-9]{1,3}|1000)(%22|\x22)?(?:%20|\+|%09|%0a|%0d)*+(%2c|,|%7d|\}))" &&
              # Volto's image gallery without criteria asks for all the
              # children of its page so: that request exactly, with only the
              # gallery's criterion as its query.
              req.http.x-plone-query !~ "(?i)&query=%7b(%22(metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)%22%3a(%22[a-z0-9_.-]*%22|[0-9]+)%2c)*%22query%22%3a%5b%7b%22i%22%3a%22path%22%2c%22o%22%3a%22plone\.app\.querystring\.operation\.string\.relativePath%22%2c%22v%22%3a%22%22%7d%5d(%2c%22(metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)%22%3a(%22[a-z0-9_.-]*%22|[0-9]+))*%7d(&|$)") ||
             (req.http.x-plone-api ~ " @search$" && req.http.x-plone-query ~ "&fullobjects(=|&|$)"))) {
        set req.http.x-plone-waf = "api-batch CWE-770 OAT-015";
    }
    # The virtual patches of plone_block_junk_json for the body of
    # @querystring-search (sort_on-text, sort-param, querystring-query,
    # querystring-value), in the JSON of its query for GET, which Volto
    # encodes with encodeURIComponent: each quote, bracket, brace, comma,
    # colon and space either encoded or not.  Without the subroutines of the
    # body: in the URL they take more than pcre2_match_limit (10000 by
    # default) for 30 criteria, and Varnish answers a 503.  So the first
    # item of the query only, and any criterion value that is an object,
    # or a list with a list or object among its items, whatever the
    # operation.
    if (!req.http.x-plone-waf && req.http.x-plone-api ~ "^GET @querystring-search$" &&
        req.http.x-plone-query ~ "&query=") {
        if (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)sort_on(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:(?:%5[bB]|\[)(?:%20|\+|%09|%0[aAdD])*+(?:(?:(?:%22|\x22)(?:[^%\x22\\&]|%(?!22|5[cC])[0-9a-fA-F]{2}|(?:%5[cC]|\\)(?:%[0-9a-fA-F]{2}|[^%&]))*+(?:%22|\x22)|-?[0-9](?:[0-9.eE+-]|%2[bB])*+|true|false|null)(?:%20|\+|%09|%0[aAdD])*+(?:%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+)*+)?(?:%22|\x22)(?:Title|Description|SearchableText)(?:%22|\x22)") {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)i(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)sort(?:[-_]|%2[dD])(?:on|order|limit)(?:%22|\x22)") {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)query(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?!(?:%5[bB]|\[)(?:%20|\+|%09|%0[aAdD])*+(?:%7[bB]|\{|%5[dD]|\]))") {
            set req.http.x-plone-waf = "querystring-query CWE-20";
        } elseif (req.http.x-plone-query ~ "(?:%7[bB]|\{|%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+(?:%22|\x22)v(?:%22|\x22)(?:%20|\+|%09|%0[aAdD])*+(?:%3[aA]|:)(?:%20|\+|%09|%0[aAdD])*+(?:%7[bB]|\{|(?:%5[bB]|\[)(?:%20|\+|%09|%0[aAdD])*+(?:(?:(?:%22|\x22)(?:[^%\x22\\&]|%(?!22|5[cC])[0-9a-fA-F]{2}|(?:%5[cC]|\\)(?:%[0-9a-fA-F]{2}|[^%&]))*+(?:%22|\x22)|-?[0-9](?:[0-9.eE+-]|%2[bB])*+|true|false|null)(?:%20|\+|%09|%0[aAdD])*+(?:%2[cC]|,)(?:%20|\+|%09|%0[aAdD])*+)*+(?:%5[bB]|\[|%7[bB]|\{))") {
            set req.http.x-plone-waf = "querystring-value CWE-20";
        }
    }
    unset req.http.x-plone-query;
    if (req.http.x-plone-waf) {
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
}

# The body of a call of plone_block_api, from its headers: JSON, or a CSV
# file for @aliases and @redirects-import (protocol enforcement: Zope reads
# a form, plone.restapi reads JSON, CWE-436), and its size (CWE-770).
# Editors upload in content, users (portrait), the control panels (site
# logo), types, aliases and redirects; a taxonomy comes with all its terms
# and translations (@taxonomy), and an image with its background to remove
# (@remove-background) or to describe (@image-metadata): there the body
# limit of plone_block_junk_body, and so in a copy or move of many
# items (a path each).  A form of the form block too, also from a visitor:
# its attachments come as base64.  Everything else, and anything else a
# visitor sends, is at most 64 KB.
# The JSON keys of the calls that a visitor makes and whose body Volto fixes
# are checked in plone_block_junk_json (x-plone-api-keys).
sub plone_block_api_body {
    unset req.http.x-plone-api-keys;
    if (req.method !~ "^(POST|PUT|PATCH|DELETE)$") {
        return;
    }
    if (!req.http.Transfer-Encoding && std.integer(req.http.Content-Length, 0) == 0) {
        # Volto sends a body with every PATCH and PUT but one; without it
        # plone.restapi reads nothing as JSON and gives a server error.
        if (req.http.x-plone-api ~ "^(PATCH|PUT) " && req.http.x-plone-api !~ " @workingcopy$") {
            set req.http.x-plone-waf = "api-body-json CWE-20";
            unset req.http.x-plone-api;
            unset req.http.x-plone-anonymous;
            call plone_waf_log;
            return (synth(400, "Bad Request"));
        }
        return;
    }
    if (req.http.Content-Type !~ "(?i)^\s*application/json\s*(;|$)" &&
        !(req.http.x-plone-api ~ " @(aliases|redirects-import)$" &&
          req.http.Content-Type ~ "(?i)^\s*multipart/form-data\s*(;|$)")) {
        set req.http.x-plone-waf = "api-content-type attack-protocol CWE-436";
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }
    if (req.http.x-plone-api !~ "^POST @submit-form$" &&
        (req.http.x-plone-anonymous ||
         req.http.x-plone-api !~ "^(POST|PATCH) (content|@(users|controlpanels|aliases|taxonomy))$|^POST @(copy|move|remove-background|image-metadata|image-metadata-regenerate|redirects-import)$|^(PUT|PATCH) @types$") &&
        (std.integer(req.http.Content-Length, 0) > 65536 ||
         (req.http.Transfer-Encoding && !std.cache_req_body(64KB)))) {
        set req.http.x-plone-waf = "api-body-size attack-protocol CWE-770";
        unset req.http.x-plone-api;
        unset req.http.x-plone-anonymous;
        call plone_waf_log;
        return (synth(413, "Content Too Large"));
    }
    if (req.http.x-plone-api ~ "^POST @login$") {
        set req.http.x-plone-api-keys = "login";
    } elseif (req.http.x-plone-api ~ "^POST @users$" &&
              req.http.x-plone-path ~ "(?i)/reset-password/*+$") {
        set req.http.x-plone-api-keys = "reset-password";
    } elseif (req.http.x-plone-api ~ "^POST @email-notification$") {
        set req.http.x-plone-api-keys = "email-notification";
    } elseif (req.http.x-plone-api ~ "^POST @login-oidc$") {
        set req.http.x-plone-api-keys = "login-oidc";
    } elseif (req.http.x-plone-api ~ "^POST @login-authomatic$") {
        set req.http.x-plone-api-keys = "login-authomatic";
    } elseif (req.http.x-plone-api ~ "^(POST|PATCH) @comments$") {
        set req.http.x-plone-api-keys = "comments";
    } elseif (req.http.x-plone-api ~ "^POST @submit-form$") {
        set req.http.x-plone-api-keys = "submit-form";
    } elseif (req.http.x-plone-api ~ "^POST @validate-email-address$") {
        set req.http.x-plone-api-keys = "validate-email-address";
    } elseif (req.http.x-plone-api ~ "^POST @captchaverify$") {
        set req.http.x-plone-api-keys = "captchaverify";
    } elseif (req.http.x-plone-api ~ "^POST @connector-data$") {
        set req.http.x-plone-api-keys = "connector-data";
    } elseif (req.http.x-plone-api ~ "^POST @remove-background$") {
        set req.http.x-plone-api-keys = "remove-background";
    } elseif (req.http.x-plone-api ~ "^(PUT|POST|DELETE) @bookmark$") {
        set req.http.x-plone-api-keys = "bookmark";
    } elseif (req.http.x-plone-api ~ "^POST @querystring-search$") {
        set req.http.x-plone-api-keys = "querystring-search";
        if (req.http.x-plone-anonymous) {
            set req.http.x-plone-api-keys = "querystring-search-visitor";
        }
    } elseif (req.http.Content-Type ~ "(?i)^\s*application/json\s*(;|$)") {
        set req.http.x-plone-api-keys = "json";
    }
}
