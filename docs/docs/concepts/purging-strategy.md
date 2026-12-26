# A purging strategy for Plone and Volto

Status: proposal, with a prototype that was measured.  The part for Varnish ships in plone-varnish 2.0, experimental: `plone/cache-groups.vcl`.  The parts for Plone and Volto are unreleased branches.

For Plone and Volto developers.  [How URLs in Plone relate to each other](url-relations.md) is the analysis behind it; R1
to R12 refer to that document.

## The idea

**A page says what it shows.  A change says what it is.  The cache brings the two together.**

Plone sends a short list of labels with each page.  Varnish keeps it with the page, and removes it before the page goes
to the visitor.  When content changes, Plone sends the labels of that change, and Varnish expires the pages that
have one of them.

Nobody has to work out which URLs are affected.  That is what makes today's purging fail: Plone knows the URLs of
the changed item, but not that a collection on the home page, a portlet in another section, or page 3 of a listing
shows it too.

## What we promise

1. **No stale page.**  After a change in Plone, no page shows the old content.  The [exceptions](#what-this-does-not-solve)
   are listed, and they are limited by the maximum age of a page.
2. **No site-wide purge for a content change.**  Only for what is really on every page: the menu, the title of
   a top-level folder, a setting.  And for a portlet that is assigned to a content type or a group: Plone does not
   know on which pages that is.  A deploy does empty the whole cache.
3. **Small.**  At most 32 labels on a page, 350 bytes.  An ordinary page has 5 to 10.  A visitor gets none.
4. **No work for integrators.**  A listing, portlet, tile or block that uses the catalog is covered without extra code.

When in doubt we expire a page too many, never one too few.  An unneeded expiry costs one render.

## The rule

**If a related item changes, the page expires.**  We do not look at which field changed, or whether the page shows that
field.

There is one exception.  The menu and the breadcrumbs are on every page of a section or site, and adding a news
item also marks its folder as modified.  Applied literally, the rule would expire the whole site for each news item.  So
the menu, the navigation portlet and the breadcrumbs only follow changes of the **structure**: something the catalog
returns for the item changed (title, description, state, URL, image, ...), apart from the modification date, the size and the comment
counters.  An item that is not published yet has the modification date as its date, so that date doesn't count either.  Saving only the
text, or adding a child, is not such a change.

## The labels

A label is a letter and a hash of six characters, such as `i4xq2j4`.  The hash is of the path, UID or group, so a label
always has seven characters, however long the path.

| Label | The page shows | Sent when | Relations |
|---|---|---|---|
| `i` item | this item | it changes in any way | R1, R2, R9 |
| `c` contents | the items in this folder | one of them changes, comes or goes, or the order changes | R6, R7 |
| `b` below | items below this folder, optionally of one type | such an item changes, comes or goes | R8 |
| `n` navigation | the menu that starts here, to a depth | the structure of an item in it changes, or their order | R4, R5 |
| `a` above | this folder is above the page | its structure or its portlets change; for the site: a setting, the theme, or a portlet for a content type or a group | R3, R11, R12 |
| `t` translations | links to the translations in this group | one of them appears, disappears or gets another URL | R10 |

There is no label for the site: that is `a` of the site root.  There is none for a "page not found" either: that page has the
`i` of the path that does not exist, and creating the item sends it.

A page `/news/item` in Classic UI, with a menu, an events portlet and a navigation portlet, with what each label is a hash of:

```
Cache-Groups: "a(site)", "a(/news)", "i(/news/item)", "n(site, 1 level)", "n(/news, 1 level)", "b(site, Event)", ...
```

### What a change sends

For an item at `/a/b/item` of type `News Item`:

| | Labels |
|---|---|
| Always | `i` of its path and of its UID |
| If visitors can see it, before or after the change | `c` of `/a/b`; `b` of `/a/b/item`, `/a/b`, `/a` and the site, without a type and with `News Item`; `b` of the site for its interfaces |
| If the structure changed | `a` of itself; `n` of the menus it can be in, if visitors can see it, its type is in the navigation, and it is not excluded from navigation |
| If it was published, retracted, moved or deleted, or linked to or unlinked from a translation | `t` of its translation group, before and after |

The change is compared with what the catalog knew before.  Create, delete, publish, retract and move need no code of their
own: they are a difference between before and after.

Two changes are not in the catalog, and have labels of their own:

| Change | Labels |
|---|---|
| The order of the items in a folder | `c` of the folder; `n` of the menus with its items; `b` without a type of the folder and of each folder above it |
| Another view or default page | `i`, `c` and `b` as above; `i` and `n` of the default page before and after |

A change in one language does not expire the translations.  Language independent fields are saved in each translation,
so those are changes of their own.

### Where a page gets its labels from

| Source | Labels |
|---|---|
| The page itself | `i`, `a` for each folder above it, `t` |
| **The catalog searches during the render** | `c`, `b`, `n`, and `i` for a search by UID |
| The relation catalog | `i` for links and images in its texts, and for related items |
| Next/previous enabled on the folder | `c` of that folder |

Recording the searches is the core of it.  The query of a collection, portlet, tile, or listing block is
not stored anywhere in a form we can search.  But each of them has to ask the catalog, so that is where we listen.  Also to searches
without a check of permissions: that can give a label too many, never one too few.

### When there are too many

With more than 32 labels, a page gets the label `any` instead of its separate items and searches.  Plone sends that label with
every change, so the page is never stale.  This happens with more than about 25 links and images on one page.  It costs an
extra render of that one page, and no other page is affected.  There is no smart merging; see [below](#rejected).

## Around it

**Expire, not remove.**  An expired page stays in Varnish for a day, for when Plone is down (a probe of the backend says so) or a new
fetch fails: Plone gives these pages `stale-if-error=86400`, and Varnish keeps a page that long after it expired.  A visitor doesn't get it
while Plone is healthy.  See {doc}`/how-to-guides/backend-down`.

**The editor sees the result at once.**  The response to the save carries the labels, so Varnish has expired the pages before
the editor gets the answer.  A `PURGE` request does the same for other Varnish servers, scripts and background jobs.

**A visit during a save.**  A page can be rendered with the old content, and reach Varnish after the purge.  So
the labels are sent again after 7 seconds.  A render that takes longer than that is caught by the maximum age.

**Maximum age.**  A page of Classic UI expires in Varnish after ten minutes.  The REST API, and so a page of Volto, after one
minute: the `with-cache-labels` profile gives the rule `plone.content.dynamic` an `s-maxage` of one minute.  Sooner when a publication, expiry or event date comes
first.  A change does not wait for this: it expires the pages that show it at once.  The maximum age only limits what a change
can't find: it is the safety net for everything on the list of exceptions.

**Browsers** always ask Varnish.  We can purge Varnish, not a browser.

**Volto.**  The server side render makes several API requests, each with its own labels.  Volto puts them together on the HTML
page, with the same maximum of 32.  Two things on every page must not count as a relation with the home page: `@navroot` contains
the complete home page with its teasers ([an accident](https://github.com/plone/plone.restapi/issues/1935)), and `@site` is
requested on the home page, but only shows settings.  The same goes for any other service that is called on the home page, except
`@comments` and `@inherit`.

One API response without labels or without `s-maxage` leaves the whole page without `Cache-Control`.  Varnish then treats it as a Volto
page without labels: it expires after 30 seconds.  Otherwise the page gets the shortest `s-maxage` and `stale-if-error` of its API responses.  So two
conditions: Volto asks Plone directly (`RAZZLE_INTERNAL_API_PATH`), because the labels don't leave Varnish, and `querystringSearchGet` is
`true`, because a listing that is requested with a `POST` has no labels.

**Headers.**  `Cache-Groups` and `Cache-Group-Invalidation` from [RFC 9875](https://www.rfc-editor.org/rfc/rfc9875), so this is not tied to
Varnish.

**Deploys** can change templates, translations and styles: empty the whole cache.  See {doc}`/how-to-guides/deploys`.

## Measured

A prototype in Plone 6.2, Classic UI and REST API.  The test loads all pages, makes a change, loads them again, and compares the HTML:
every page that differs must have expired.  That check does not know how the labels work, so it also finds relations that nobody thought of.

The numbers below are from an earlier version of the labels, and were not measured again since.  The tests of the branch do the same
check for each scenario, on a site of 9 pages, also with a real Varnish in front of Plone.

On a site of 53 pages:

| Change | Pages that changed | Expired, menu of 1 level | Expired, menu of 3 levels |
|---|---|---|---|
| Text of a page | 1 | 2 | 2 |
| Text of a news item | 1 | 3 | 3 |
| Text of a top-level folder | 1 | 1 | 1 |
| New news item | 3 / 53 | 3 | 53 |
| Title of a news item | 3 / 53 | 3 | 53 |
| Title of a top-level folder | 53 | 53 | 53 |

- No stale page in any of the scenarios, also with a real Varnish in front of Plone.
- Plone, Volto and Varnish together, 19 kinds of changes: every page from Varnish was the same as a fresh one from Volto.  Ordinary
  Volto pages have 4 to 8 labels, 42 to 86 bytes.
- Classic UI: at most 10 labels per page, 108 bytes.  A change sends 44 to 72 labels, 0.5 to 0.8 kilobyte.
- Finding the labels takes 0.5 ms, of 50 ms for a page.

With three levels, news items are in the menu in this test.  On a real site they are not, and the numbers of the one-level menu apply.

## What this does not solve

| | What happens | Solution |
|---|---|---|
| **Links and images in a text** | The page expires, but Plone renders the old URL again: it keeps transformed texts in memory for up to an hour | Has to be fixed in Plone |
| **Results in Plone's own memory cache** (`ram.cache`) | The second render does not search, so the page misses that label.  In core: the language links and the XML sitemap | Language links: solved, `t` does not come from a search.  In general: labels have to be stored with the result |
| **Settings on the home page** | Every Volto page contains the fields of the home page (`@navroot`), and add-ons may use them for settings.  Only its title, URL and other catalog fields expire the other pages.  Otherwise each edit of the home page would empty the site | Maximum age, or a line of code in the add-on |
| **Dates** | Publication, expiry and the start of an event are not a change | The maximum age of every page ends at the first of these dates.  For a repeated event, whose next date is not in the catalog, it is one minute |
| **Views that don't use the catalog** | External feeds, SQL, `objectValues()` | Maximum age, or one line of code in that view |
| **Sitemaps** | `sitemap.xml.gz` and the like list every public item, but have no `Cache-Control`.  Varnish keeps them for an hour, and a PURGE doesn't reach them | A new item is in the sitemap within an hour |
| **Page not found** | A 404 only has the `i` of the path that does not exist, not the labels of the menu on it.  A 404 expires in Varnish after five minutes | Maximum age of a 404 |
| **A very large change** | Moving a folder sends labels for each item in it | Many small requests; not measured yet for thousands of items |

## Rejected

**Compute the URLs at the time of the change.**  Works for R1 to R6, not for queries (R8), which are the most common
relation of a news item.  And a URL has an unlimited number of variants: `?b_start=20`, `/view`, `@@images`.

**Let Plone check each request** (an ETag with the catalog counter).  Never stale, and what Plone does now.  But each
visit reaches Plone, and each change makes every page invalid.

**Only a short maximum age.**  Simple, but the editor doesn't see the result of a save, and the cache is empty when you need it.

**Store all queries and compare them with a change.**  Exact, but every portlet, tile and block would have to register its query, and
add-ons that do not would be stale without anybody noticing.

**A label for each item on the page.**  A listing of 300 items sends kilobytes, and a *new* item still is in none of them.

**Follow which fields a page shows.**  Saves a few renders, for three versions of each label and rules that nobody can keep in their
head.

**Merge labels until they fit.**  An earlier version had at most five labels and merged the closest ones.  It worked, but took
almost a hundred lines, and no one could predict what a page ended up with.

## Where it belongs

- **Products.CMFPlone** should announce a search and a change in the catalog with an event.  Until then plone.app.caching
  has to patch eleven methods: five of the catalog, one for UIDs, two for the view and default page, two for portlets, and
`@navroot` of plone.restapi.  This is the part most in need of a decision from others.
- **plone.app.caching**: the labels.  [PR 167](https://github.com/plone/plone.app.caching/pull/167), a draft.
- **Volto**: collecting the labels of the API responses.
- **This repository**: the Varnish rules.

There is an open PLIP with the same goal, [Add native tag-based caching to
Plone](https://github.com/plone/Products.CMFPlone/issues/4114).  The author of collective.purgebyid, in production since 2013,
offered there to bring that code into core, and sketched the same approach for queries: tags derived from the catalog
search.  This proposal is a tested version of that sketch.  It should become part of that PLIP, not a competitor.

## How to disprove it

Find a page that differs after a change and did not expire.  Each report becomes a scenario in the test; that
found the language links, the next/previous links and the settings of a collection portlet.
