---
myst:
  html_meta:
    "description": "Run plone-varnish in front of Plone and Volto on your own machine, and see it cache and block."
    "property=og:description": "Run plone-varnish in front of Plone and Volto on your own machine, and see it cache and block."
    "property=og:title": "Protect a Plone site on your own machine"
    "keywords": "Plone, Varnish, plone-varnish, Protect a Plone site on your own machine"
---

# Protect a Plone site on your own machine

In this tutorial we start a Plone site with Volto behind plone-varnish, on your own machine.
We will see Varnish cache its pages, block a few attacks before they reach Plone, and log why.

You need Docker, a clone of the [plone-varnish repository](https://github.com/zestsoftware/plone-varnish) with the branch of 2.0 checked out, and port 8090 free:

```shell
git clone -b 2.0.x https://github.com/zestsoftware/plone-varnish.git
cd plone-varnish
```

## Start the site

In the clone, go to the Volto example and start it:

```shell
cd example/volto
docker compose up -d --build
```

The first start downloads the images and builds Varnish, which takes a few minutes.
Plone creates its site on the first start, which takes about half a minute more.
Check that all four services are up:

```shell
docker compose ps
```

The output should look something like this:

```text
SERVICE    STATUS
backend    Up 2 minutes (healthy)
frontend   Up 2 minutes (healthy)
traefik    Up 2 minutes
varnish    Up 2 minutes
```

Notice that `backend` (Plone) and `frontend` (Volto) are not published on a port of their own.
Every request goes through `traefik` and `varnish` first.

If `backend` or `frontend` still says `(health: starting)`, wait a minute and run `docker compose ps` again.

## Open the site

Open http://plone.localhost:8090 in your browser.
You see the front page of a new Plone site.
Log in with the user name `admin` and the password `admin`: editing works as on any Plone site.

## See the cache

Ask Varnish for the front page twice, without being logged in:

```shell
curl -sI http://plone.localhost:8090/ | grep -i x-cache
curl -sI http://plone.localhost:8090/ | grep -i x-cache
```

The output should look like this:

```text
X-Cache: MISS
X-Cacheable: YES - Volto page, 30.000
X-Cache: HIT
X-Cacheable: YES - Volto page, 30.000
```

The first request went to Volto, the second came from Varnish.
Notice the `30.000`: Varnish keeps a page that Volto renders for 30 seconds.

## Block an attack

Now we act as a scanner.
Follow the log of Varnish in a second terminal, in the same folder:

```shell
docker compose exec varnish varnishlog -g request -q 'VCL_Log ~ "^waf:"'
```

It shows nothing yet.
In the first terminal, ask for a file that scanners look for:

```shell
curl -sI http://plone.localhost:8090/.env | head -1
```

```text
HTTP/1.1 404 Not Found
```

The second terminal now shows the request, with these lines among others:

```text
-   ReqURL         /.env
-   VCL_Log        waf:scan
-   VCL_Log        waf-attack:attack-lfi
-   VCL_Log        waf-cwe:CWE-552
```

Varnish answered with a 404 itself: Plone never saw the request.
`waf:scan` is the rule that blocked it, and the lines below it name the type of attack.

Open these URLs in your browser too, and watch each appear in the log.
Log out first, or use a private window: logged in, the REST API is no longer anonymous.

| URL | Answer | Rule in the log |
|---|---|---|
| http://plone.localhost:8090/wp-login.php | 404 | `waf:software:wordpress` |
| http://plone.localhost:8090/manage_main | 404 | `waf:system` |
| http://plone.localhost:8090/?q=%3Cscript%3Ealert(1)%3C/script%3E | 400 | `waf:query-attack` |
| http://plone.localhost:8090/?file=../../../etc/passwd | 400 | `waf:query-files` |
| http://plone.localhost:8090/++api++/@users | 401 | `waf:api-anonymous` |

Each gets a short error page from Varnish.

Now search the site for the same words that an attack uses, as a visitor would:
http://plone.localhost:8090/search?SearchableText=union%20select.
You get the search page, and the log shows nothing: the rules block attacks, not the words.

## Clean up

Stop the log with {kbd}`Ctrl-C`.
Stop the site and remove its data:

```shell
docker compose down -v
```

You have run a Plone site behind plone-varnish, and seen it cache pages, block attacks before they reach Plone, and log the rule for each.

## Next steps

-   {doc}`/how-to-guides/set-up` puts plone-varnish in front of your own site.
-   `example/classic` is the same stack for Classic UI, on port 8091.
-   {doc}`/reference/security-terms` lists every rule that can appear in the log.
-   {doc}`/concepts/request-flow` explains why a request goes through Traefik twice.
