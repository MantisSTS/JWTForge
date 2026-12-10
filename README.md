# JWT Forge

A Burp Suite extension for testing applications that issue **very short-lived JWTs**.

It learns every token on the wire, works out which session each one belongs to, and keeps
your requests working: a stale token is swapped for the newest issue of the *same* session
automatically. On top of that it can send requests as a *different* role, replay traffic as
another role and tell you when the authorisation check is missing, and keep roles you are
not actively browsing as alive in the background.

Built for the situation where a token expires in a few minutes and privilege-escalation or
BOLA testing turns into a cycle of re-logging-in and re-pasting tokens.

---

## Contents

- [Install](#install)
- [The one concept to understand](#the-one-concept-to-understand)
- [Quick start](#quick-start)
- [The four tabs](#the-four-tabs)
- [Role swapping vs shadow replay](#role-swapping-vs-shadow-replay)
- [How a verdict is reached](#how-a-verdict-is-reached)
- [Session cookies, not just JWTs](#session-cookies-not-just-jwts)
- [Keeping a session alive](#keeping-a-session-alive)
- [What generates traffic](#what-generates-traffic)
- [Settings reference](#settings-reference)
- [Known limits](#known-limits)
- [Building and testing](#building-and-testing)
- [Licence](#licence)

---

## Install

```bash
git clone https://github.com/MantisSTS/JWTForge.git
cd JWTForge
./build.sh
```

Then in Burp: **Extensions → Add → Java →** `jwt-forge.jar`. A **JWT Forge** tab appears.

`build.sh` downloads the Montoya API jar and compiles with plain `javac`. There is no
Gradle, no Maven and no bundled dependencies: Burp supplies the API at runtime, so the
extension is a few hundred KB of your own classes and nothing else.

Requires a JDK (17 or newer) to build. Tested against Burp 2026.10 and Montoya API 2026.7.

---

## The one concept to understand

Everything rests on **identity matching**.

When Forge sees a token it decodes the payload and fingerprints it, using every claim
*except* the ones that are re-minted on each refresh:

```
ignored: iat  exp  nbf  jti  nonce  auth_time  sid  session_state  origin_jti  event_id  ...
kept:    sub  aud  iss  client_id  roles  scope  tenant_id  email  ...   (plus alg and kid)
```

Two tokens with the same fingerprint are **the same session at different points in time**.
Two tokens with different fingerprints are **different sessions**, full stop.

Opaque session cookies cannot be fingerprinted this way, because there is nothing inside
them to read. They get identity from you instead, once, and are then followed by
continuity: see [Session cookies, not just JWTs](#session-cookies-not-just-jwts).

That single rule gives you the behaviour you want without configuration:

| Situation | What happens |
|---|---|
| Your token refreshed 30 seconds ago | The old one is replaced with the new one |
| You have admin and low-priv tokens side by side | Tracked separately, never mixed up |
| Two browser profiles, two users, both logged in | Two independent live sessions, both kept fresh |
| You hand-edited `sub`, a role or the `alg` | Different fingerprint, so Forge leaves it alone |
| You hand-edited only `exp` | **Same** fingerprint (it is a volatile claim), so it *will* be replaced |

That last row is the one gotcha. If you are deliberately testing an extended `exp`, add
`X-JWTForge: off` to the request (the header is stripped before sending), or untick Repeater
under *Refresh stale tokens in*.

The ignored-claim list is editable, and the **Claims** tab shows exactly which claims went
into the fingerprint, so you never have to guess what is being matched on.

---

## Quick start

### 1. Stop tokens expiring under you

Nothing to configure. Load the extension, log in through Burp, and work normally. Requests
in Proxy, Repeater, Intruder and Scanner get their stale tokens topped up from whatever the
proxy has most recently seen. Altered requests are highlighted cyan with a note.

### 2. Work as a different role

For focused manual testing — walking object IDs in Repeater, running Intruder over a list.

1. **Identities** tab: name your sessions in the **Role** column (`admin`, `low-priv`).
2. **Role swapping** tab: pick `any identity` → `low-priv`, press **Add rule**.
3. Tick **Enable role swapping**.

Every request in Repeater and Intruder now goes out as `low-priv`, with that role's freshest
token, highlighted orange with a `SENT AS low-priv` note. An orange banner states it is live.

### 3. Hunt broken access control while you browse

For breadth — automatic coverage with verdicts.

1. **Identities** tab: tick **Test** on the session you are browsing as, **Replay as** on the
   role you want it tested against.
2. **Access control** tab: tick **Enable shadow replay**.
3. Browse the application as normal.

Every request is sent a second time as the other role and a third time with no credentials.
Results land in the table, worst first by colour. Tick **Show flagged only** to hide the
rows that are working correctly.

Shortcut for steps 1–2: right-click any request in Proxy history →
**JWT Forge: test this session against → \<role\>**. That sets both ends at once.

### 4. Keep a role alive while you are not using it

A role you are not browsing as dies in minutes, which makes it useless to swap into.

Forge nominates each session's refresh request on its own: whichever request produced a
newer token. It shows in the **Keepalive via** column. Tick **Keepalive** on that row and it
is replayed shortly before the token expires. Nothing is sent until you tick it.

---

## The four tabs

### Identities

Every session Forge has seen, newest sighting first. One row per session.

| Column | Meaning |
|---|---|
| **Role** | Your name for this session. Editable. Used everywhere else. |
| Identity | The naming claims, so you can tell who it is |
| Roles / scope | Whichever of `scope`, `roles`, `realm_access` etc. the token carries |
| Expires in | Live countdown, or `EXPIRED` |
| **Keepalive** | Replay this session's refresh request before it expires |
| Keepalive via | The request that will be replayed |
| **Test** | The session under test for shadow replay |
| **Replay as** | Shadow replay re-sends requests as this session |
| **Pinned** | Never refresh this session, never use it to refresh others |
| Seen / Refreshed / Swapped | Counters |

Selecting a row fills four panes below: **Summary**, **Claims** (what defines the identity
and what is ignored), **Token** (the raw JWT), and **Keepalive request** (the actual request
that would be replayed, in a Burp editor).

### Role swapping

Explicit rules: *requests carrying X are sent as Y*. See
[below](#role-swapping-vs-shadow-replay).

### Access control

Shadow replay settings and results. Selecting a result fills four tabs:

| Tab | Holds |
|---|---|
| **Summary** | The verdict, the pair compared, the reasoning as a short list, and a sentence on how far the verdict can be taken |
| **1 · \<subject\>** | The subject's own request and response |
| **2 · as \<other role\>** | The replayed pair |
| **3 · No credentials** | The stripped pair, or why it was not sent |

Each message tab is a pair of Burp's own read-only editors, so you get pretty-printing, the
Inspector, raw and hex views and Ctrl-F. On a leak, the response editor opens with the
leaked value already in its search box.

### Activity

A running log of everything Forge did and why: tokens learned, substitutions made, keepalives
fired, verdicts reached, and every refusal with its reason.

---

## Role swapping vs shadow replay

Both send a request as another identity. The difference is whether your **real** request
changes.

| | Role swapping | Shadow replay |
|---|---|---|
| Your request | **modified in flight** | untouched |
| Extra traffic | none | 2–3× |
| Output | the response, in your tool | a verdict row plus three messages |
| Driven by | rules (`from → to`) | **Test** / **Replay as** ticks |
| Default tools | Repeater, Intruder | Proxy |
| Shown as | orange highlight, `SENT AS <role>` | rows on the Access control tab |

**Use role swapping** for focused manual work: one endpoint in Repeater resent twenty times,
or Intruder over 500 object IDs, all as the low-priv user, with the token kept fresh
throughout. Shadow replay cannot do this — it reacts to traffic, it does not drive it.

**Use shadow replay** for breadth: browse the privileged UI and get coverage with verdicts
across everything you touch.

> **Do not enable both on the same tool.** If role swapping rewrites your Proxy traffic to
> `low-priv` and shadow replay then replays it as `low-priv`, the comparison is a role
> against itself. Forge skips those pairs, so you get **silently zero rows** rather than an
> error. The defaults keep them apart.

---

## How a verdict is reached

Status codes and body lengths cannot tell *"the server handed over someone else's data"*
apart from *"two users see the same page template"*. So evidence is weighed in order of how
much it actually proves.

**1. Identity markers — the strong signal.**
Each session's naming claims (`sub`, `email` and its local part, `preferred_username`,
`name`, `tenant_id`, `*_id`, …) become markers, **minus any value the two sessions share**,
so a common issuer, tenant or role name can never trigger it. If the other role's response
contains the subject's own markers, the server served the subject's record to someone else.

**2. Denial detection.**
Configured statuses (401, 403) *and* a list of editable regexes for apps that refuse with a
200 (`access denied`, `not authori[sz]ed`, `insufficient privileges`, …). A confirmed leak
outranks a denial match, so a page that both refuses *and* leaks is never filed as enforced.

**3. The no-credentials probe.**
The same request is sent again with the `Authorization` header and any JWT cookie removed.
If that still returns the subject's response, the endpoint was never authenticated and the
two-role comparison proves nothing — though the missing authentication may be the finding.
This is the biggest source of false positives in this kind of testing, which is why it is on
by default.

**4. Content similarity**, as word-set overlap rather than byte length, so a timestamp or
nonce does not break the comparison and reordered JSON does not either.

### The verdicts

| Verdict | Colour | Meaning |
|---|---|---|
| `LEAK - other role received the subject's data` | **red, bold** | The subject's own identifiers came back in the other role's response |
| `SAME - check access control` | red | Same status, body all but identical, but no markers were available to confirm a leak |
| `near-identical - check` | amber | Same status, similarity at or above 90% |
| `no credentials needed` | amber | The same response comes back with no token at all |
| `same status, different body` | — | Usually the other role being served its own data |
| `scoped to the other role` | green | The response carries the other role's identifiers and none of the subject's: a working check |
| `enforced` | green | Refused, by status or by wording |
| `different` | — | Any other status change, including a redirect to login |
| `original failed` | — | The subject's own request was not a success, so there is nothing to compare |

Only the first four are flagged. **Show flagged only** filters to those.

> Similarity is a **prompt, not a finding**. Only `LEAK` comes close to self-proving, and
> even that is worth reading before it goes in a report. A `SAME` verdict says in as many
> words that it could not confirm a leak from content.

---

## Session cookies, not just JWTs

Forge follows opaque session cookies (`JSESSIONID`, `PHPSESSID`, `laravel_session`, a
bearer-less `sid`) as sessions too, and once bound they behave like any other identity:
refreshed in place, usable in swap rules, shadow-replayed, kept alive.

The difference is **where identity comes from**, and it matters:

| | JWT | Session cookie |
|---|---|---|
| Identity | Read off the claims. Nothing to configure. | **You name it, once.** |
| Expiry | `exp`, so keepalive counts down to it. | Whatever `Set-Cookie` said, usually nothing. Keepalive runs on an interval. |
| Rotation | Matched by fingerprint. | Followed by chain of custody. |
| Leak detection | Markers come from `sub`, `email`, `name`… | **You type the markers in**, or it can only measure similarity. |

`JSESSIONID=9F2A41C8...` says nothing about whose session it is. No amount of cleverness
extracts a user from it, so Forge does not pretend otherwise: you tell it once, from a
request you know is logged in as that role.

**Binding one.** Right-click a request in Proxy history →
**JWT Forge: track cookie as session →** pick the cookie → name the role. That name, with
the host and the cookie name, *is* the identity, so it survives every rotation of the
value. JWT cookies are not offered (they are already followed by their claims), and nor
are values under 8 characters, which are too short to substitute safely.

**How rotation is followed.** A `Set-Cookie` is credited to the session whose value the
request that earned it was carrying — including a value that session held several
rotations ago, so a request captured before a rotation is still recognised and refreshed
rather than left to fail. Where the request carried nothing recognisable, which is what a
fresh login looks like, the new value is adopted only if **one** session tracks that
cookie. With two roles in play there is nothing to choose between them, so Forge says so
in the Activity log instead of guessing — guessing would silently swap your roles over.

**Markers.** Select the row → **Marker values…** → one per line: the user's name, email,
record id, anything a page renders for them. Without these, a cookie session can only ever
reach `SAME`, because there is nothing in an opaque value to look for in a response. With
them, `LEAK` works exactly as it does for a JWT, and values shared with the other role are
still discounted.

**Keepalive** for a cookie session cannot ask "is there a newer credential?", because
extending an opaque session usually leaves no trace on the wire. So the test is inverted:
the keepalive counts as working unless the response **reads as a refusal** — a configured
status, a 5xx, a redirect to a login, or one of the denial patterns. Those patterns are
shared with verdict detection, so tuning them on the Access control tab tunes both.

To turn the whole thing off, untick *follow bound session cookies*. It is inert until you
bind something, so there is nothing to disable if you do not use it.

## Keeping a session alive

- Forge spots the refresh request itself: whichever request's **response produced a newer
  token** for a session becomes that session's candidate, shown in **Keepalive via**. For an
  OAuth SPA that is the `POST /token` call; for a session-cookie app it is whichever endpoint
  hands out the JWT.
- **Nothing fires until you tick Keepalive on that row.** Off by default, everywhere.
- Fires when the token has under 60 seconds left (configurable), at most once every 20
  seconds per session.
- The replay goes out with current tokens substituted *and* cookie values taken from
  **Burp's cookie jar**, which is what makes it survive providers that rotate the httpOnly
  refresh cookie on every use.
- Cookies the keepalive response sets are **put back into the cookie jar**. This matters more
  than it sounds: Burp's jar only records cookies from the tools ticked in its own settings,
  and extension traffic is never one of them, so without this a rotated refresh cookie is
  lost and the next keepalive replays a spent one. Untick *store cookies it sets back* to
  leave the jar alone.
- A re-issued token whose claims have **drifted** is followed. Providers commonly drop `amr`
  and `acr` once a login is no longer fresh, which changes the fingerprint even though it is
  the same session. When the new token names the same subject and is the same kind of token
  (same `aud`, `typ` and `azp`), the session carries on in the new row and requests still
  holding the old token are refreshed to it. Untick *follow re-issued claims* to disable.
- A failing keepalive **backs off and keeps trying**: 20s, 40s, 80s and so on up to 5 minutes.
  It never switches itself off, because an overnight run should survive a dropped VPN or a
  provider having a bad minute. After three failures in a row the Activity log says so once,
  with what to do about it.
- If Burp or the machine is **suspended**, no keepalive fires while it is asleep. On waking
  the log says how long the gap was, so a dead session in the morning is explained rather
  than silent. Nothing can save a session whose refresh token expired during the gap.
- Keepalive requests carry the bypass header, so a live swap rule can never hijack the
  refresh call itself.

If the auto-detected request is wrong, right-click the real one in Proxy history →
**JWT Forge: use as keepalive request for → \<role\>**. A hand-picked request is never
overwritten by a detected one.

---

## What generates traffic

Worth being precise about, since this runs against live targets.

| Feature | Default | Traffic |
|---|---|---|
| Refreshing stale tokens and cookies | **on** | None. Modifies requests you already sent. |
| Following bound session cookies | on, but inert until you bind one | None. |
| Role swapping | **off** | None. Modifies requests you already sent. |
| Shadow replay | **off** | 1 extra request per original, per ticked role |
| No-credentials probe | on | 1 further extra request, only when shadow replay sends |
| Keepalive | **off**, per session | 1 request per session per token lifetime |

Anything that alters or generates traffic **starts switched off and is never restored from
the project file**, so reloading the extension cannot quietly resume sending requests. While
any of it is live, the banner at the top of the tab says so in plain words.

Shadow replay is **GET, HEAD and OPTIONS only** by default. Untick *Safe methods only* and
POST, PUT, PATCH and DELETE are replayed too — which finds write-side BOLA, and also writes
to the target twice (the no-credentials probe uses the same queue). The Activity log warns
you when you switch it off. For a single write request, prefer right-click →
**JWT Forge: replay as**, which ignores the method filter and sends exactly one.

### Escape hatches

- **Per request:** add `X-JWTForge: off`. The header is stripped before the request leaves
  Burp, so the target never sees it.
- **Per session:** tick **Pinned**. Never refreshed, never used to refresh others.
- **Everything:** untick **Enabled** on the Identities tab.

---

## Settings reference

| Setting | Default | Notes |
|---|---|---|
| Enabled | on | Master switch |
| In-scope traffic only | on | Keeps the store clean and stays inside the engagement |
| Highlight and annotate altered requests | on | Cyan for a refresh, orange plus `SENT AS` for a swap |
| Learn tokens from responses | on | Login and refresh responses, `Set-Cookie` included |
| Refresh stale tokens in | Proxy, Repeater, Intruder, Scanner | Extensions off |
| Learn tokens from requests in | Proxy | Excludes Repeater so hand-edited tokens never become the stored "freshest" |
| Claims ignored when matching | 22 volatile claims | Editable; changing it clears the store |
| Role swapping | **off** | Per-tool: Repeater, Intruder |
| Shadow replay | **off** | Per-tool: Proxy |
| Safe methods only | on | GET, HEAD, OPTIONS |
| Replay each request shape once | on | Keyed on method, path, parameter shape and the pair |
| No-credentials probe | on | Only ever sends when shadow replay does |
| Denial statuses / patterns | 401, 403 / 8 phrases | Editable; a leak always outranks a match |
| Identical / near thresholds | 99% / 90% | Word-set similarity |
| Keepalive | **off**, per session | Lead time 60s, cookie jar on |

Settings persist in the Burp project file. Sessions, swap rules and the Test / Replay as /
Keepalive ticks do not, because they name tokens from a live login.

---

## Known limits

Stated plainly, because a tool that overstates itself is worse than no tool.

**Token handling**

- Where a request carries two headers of the same name, only the first is updated.
- A token split across elements, or URL-encoded in a way that breaks the base64url run, is
  not detected.
- When a request carries several tokens for different sessions (an access token and an ID
  token, say), a role swap replaces all of them with the target's one token.
- Nothing is ever minted or re-signed. If a session's freshest token has expired and
  keepalive cannot revive it, the row shows `EXPIRED` and you log in again.
- A session cookie is substituted **by value**, so a value under 8 characters is left
  alone and an app that re-uses a session id verbatim elsewhere in the request would see
  both copies change. Only values the session is known to have held are ever replaced.
- Two roles sharing one browser profile cannot be told apart by cookie: bind each from a
  request you know is logged in as that role, and re-bind after a login that Forge could
  not attribute.

**Detection**

- Content-based leak detection needs the subject's token to carry a claim a response would
  actually render. Sessions whose tokens hold no naming claim can only ever reach `SAME`, and
  the Summary pane says so for that session.
- Markers are matched as substrings. Values under four characters, bare numbers under five
  digits and about two dozen generic words are excluded, but a `sub` of `0001` would still be
  a poor marker.
- Similarity is generous with templated pages. A `SAME` on an HTML shell where the real
  difference is below the fold is expected behaviour, not a detector bug.
- The no-credentials probe strips the `Authorization` header and JWT cookies. An app
  authenticating with an opaque session cookie will still look authenticated to it, so
  `no credentials needed` means "no *token* needed".

**Keepalive**

- It cannot follow a rotating refresh token that is **opaque and in the body**: the captured
  request would resend a spent one. Rotating refresh *cookies* are handled via the cookie
  jar, and a refresh token that is itself a JWT is tracked and substituted like any other.
- No keepalive fires while Burp or the host is suspended. Sleeping through a refresh token's
  lifetime ends the session, and no extension can prevent that.
- It cannot beat a server-side **absolute** session cap. Keepalive defeats idle timeouts; an
  identity provider that ends every session after a fixed number of hours will still end
  yours, however fresh the access token is.
- Keepalive ticks are **not restored** when the extension reloads, by the same rule that
  keeps swapping and replay off at load. After reloading Burp, re-tick the sessions you want
  kept alive.

---

## Building and testing

```bash
./build.sh    # fetch the API jar, compile, write jwt-forge.jar
./test.sh     # 201 self-checks, no Burp required
```

The self-checks cover identity matching and normalisation, cross-session isolation, freshness
ordering, token discovery, swap-rule precedence and gating, settings persistence, cookie-jar
merging, marker extraction, similarity scoring, and every verdict path — including the
orderings that stop a denial message masking a leak, and a leak masking a public endpoint.

Anything needing a live `HttpRequest` (the per-element rewriting itself, the keeper and
replayer end to end, and the whole UI) **cannot be unit tested outside Burp**, because
Montoya's message factories are implemented by Burp at runtime. Those paths are exercised by
using the extension.

### Layout

```
src/main/java/forge/
  JWTForge.java      extension entry point and the HTTP handler
  Jwt.java           decode, fingerprint, freshness
  Json.java          dependency-free JSON reader
  TokenStore.java    the freshest token per session
  Config.java        settings and persistence
  Rewriter.java      per-element token substitution
  Freshen.java       substitutions for the keeper and replayer
  SwapRule.java      one "sent as" rule
  Replayer.java      shadow replay queue and worker
  Detector.java      verdicts
  Markers.java       identifying values from claims
  Similarity.java    word-set overlap
  Strip.java         the unauthenticated variant of a request
  Cookies.java       cookie-jar merge
  SessionKeeper.java background keepalive
  Menu.java          right-click actions
  ForgeTab.java      suite tab, Identities
  SwapPanel.java     Role swapping
  ReplayPanel.java   Access control
  MessagePair.java   a Burp request/response editor pair
```

---

## Use it where you are allowed to

This is a penetration testing tool. It modifies requests, sends requests you did not type,
and will happily send write requests as a second identity if you tell it to. Use it only
against systems you have written authorisation to test.

---

## Licence

MIT. See [LICENSE](LICENSE).
