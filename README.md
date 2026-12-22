# HeadMaster

A Burp Suite extension for assessments where the target sits behind Okta, Duo or similar SSO / MFA that cannot be
scripted, so an unattended (headless) engagement can't log in by itself.

The tester signs in once by hand (MFA on their phone). HeadMaster captures the session, keeps following the
cookies and headers the app keeps rotating, and injects the current valid values into the requests of Burp's Crawl
and Audit, so the scan stays authenticated without a re-login or a static cookie that goes stale.

It is also a small generic header tool: set or strip fixed headers (for example a header that flags pentest traffic)
on in-scope requests.

## Session sharing

New projects isolate captured cookies and followed headers by exact hostname, ignoring case.
Ports and schemes on the same host share a session. A wildcard scope entry still gives each
matching host its own jar. Static headers and rules remain project-wide. Templates use the
destination's jar and fall back to the current request. Existing request values are not scrubbed.

Existing projects open in **Sessions: Shared (legacy)** so all ticked hosts continue sharing.
Click **Sessions**, uncheck legacy sharing and leave the list empty for isolation. To share
within an app, enter one group per line and click OK. For example,

```text
app.example.org, api.example.org
portal.example.net, files.example.net
```

Use exact hostnames without ports, schemes or wildcards. Each host can appear only once.
Groups do not expand scope. All group members share all captured names, including logout
and freeze operations. Unlisted hosts stay isolated. Unticking a host does not clear its data.

Splitting returns each saved value to its recorded source host. Other members may need to
sign in again. When names collide during a merge, frozen values take priority, then the most
recently changed value. Confirming discards the other copies. **Clear jar** clears every group.
Pause traffic when changing groups. Older extension builds do not enforce isolation.

## Features

- **Hosts in scope:** a Burp-style table (checkbox, Add / Edit / Remove / Up / Down / Paste, Select all / none).
  Entries are case-insensitive full-match regexes; a plain host (`app.example.org`) or glob (`*.example.org`) is
  converted to a regex for you, anything else is taken as a regex. Hosts seen in **Proxy** traffic (and everything
  already in Proxy history at load) are added automatically, **unticked**; tick the ones you want. Nothing ticked =
  the extension does nothing, so nothing leaks to other hosts. Saved per project.
- **Follow cookies / headers (left, "Follow & set"):** remembers the newest value of each configured cookie and header
  and writes it into outgoing requests. Learned from
  - `Set-Cookie` and response headers of the tools ticked under "Learn from";
  - what proxied clients (the Burp browser, external Chrome, curl, ...) send in their own requests (`Cookie` +
    followed headers), so a session that is already logged in is picked up on the next request.

  The captured values are saved in the Burp project file, so reloading the extension or restarting Burp keeps the
  session (if the app has expired it meanwhile, browse once through the proxy to refresh it).
  Empty value / past expiry removes a cookie (logout). Responses with 401/403 are never learned from (they hand back
  an anonymous cookie that would overwrite the good one).
- **Static headers:** one per line, `Name: value` sets/adds, `-Name` removes, `# comment`. Use it to flag pentest
  traffic (`X-Pentest: ENG-1234`) or strip/replace anything else. A line with no colon (and no leading `-`) is not
  a header: the status line says how many lines were ignored. Like everything HeadMaster does, statics are applied
  only to requests from the tools in the Burp rule's Tools scope, so add **Proxy** to it to put them on browser traffic
  (the Next steps line says so when it is missing).
- **Rules (second tab next to "Follow & set"):** an ordered table (On, Action, Target, Name, Match, Value) run top to
  bottom on every request to a ticked host, after the follow and static steps. **Action** is Set, Remove or Replace;
  **Target** is a Header, Cookie, Query parameter or the Body (Body supports Replace only). Set adds the item or
  updates it if present; Remove drops it; Replace applies a regex to its current value and leaves the request alone if
  it does not match (`$1` works in the replacement). Add / Edit (also double-click) / Remove / Up / Down / Paste; a rule
  that cannot work (no name, bad regex) is refused in the dialog, and one pasted or loaded that way stays in the table
  but is never applied. Saved per project. Paste takes one rule per line:
  `SET HEADER X-A = v`, `REMOVE COOKIE c`, `REPLACE QUERY q /re/ = repl`, `REPLACE BODY /re/ = repl` (write a literal
  `/` in the regex as `\/`; `#` starts a comment line).
  - **Value templates** (Set value and Replace replacement): `${uuid}` `${rand:N}` (hex) `${epoch}` `${epochms}`
    `${iso}` `${counter}` (+1 per request) `${cookie:NAME}` `${header:NAME}` (the captured value, else the request's
    own) `${b64:X}` `${unb64:X}` `${url:X}` `${unurl:X}` `${sha256:X}`. They nest, innermost first:
    `${b64:${cookie:session}}`. An unknown `${name}` is left as written so a typo is visible. Generated text is
    inserted verbatim (a `$` or `\` in a cookie value is not read as a regex group).
  - The status line and the banner show how many rules are active; a rule that throws counts as a failure and raises
    the tab dot, it never blocks the request.
- **Captured values (live table):** every followed cookie and header is a spreadsheet-style row (Type, Name, Host,
  Updated = last time the value *changed*, Value). Long values soft-wrap inside the cell, with no horizontal
  scrollbar and no newlines inserted, so a copy is byte-exact. Single-click selects rows (Ctrl/Shift for several);
  double-click a Value to get a selectable text view with everything pre-selected; **Ctrl+C** copies the value
  (several rows: `name<TAB>value` lines); **Delete** or **Remove** drops the selected rows from HeadMaster's saved
  session (they return if the app sets them again). Right-click offers the same actions. While you are inside a
  Value cell the table pauses refreshing so the text under your selection doesn't change.
- **Freeze:** select values and click **Freeze** to keep the exact value you have now: the app's later `Set-Cookie`
  or header values (and a logout that would drop it) no longer replace it, so it keeps being injected unchanged. The
  row shows `(frozen)`; **Unfreeze** lets the next value in. Saved with the session.
- **Decoded view + sending:** selecting one row shows it decoded: **JWT** (header, payload, `iat`/`nbf`/`exp` as
  dates, signature size), **Flask/itsdangerous signed cookies** (zlib payload, signing time), base64 (text / JSON /
  hex), URL-encoded. **Send to Decoder** puts the (Bearer-stripped) value in Burp's Decoder.
- Everything is applied by one `SessionHandlingAction` named "HeadMaster".
- A **Next steps** checklist in the tab shows what is left before you start Crawl and audit. The extension never
  starts a scan itself.

### Choose "Learn from" carefully

Any ticked tool whose response sets a followed cookie updates the saved session, for ticked hosts. Repeater,
Intruder and Extensions are risky: testing another account in Repeater (for example to check that one user can't read
another's data) makes the crawl and audit continue **as that account**, and Intruder can do the same (a failed login
that still returns a 200 with a fresh cookie). Nothing else warns you. Keep **Proxy + Scanner** ticked; the tab shows a
warning whenever Repeater, Intruder or Extensions is ticked. Or untick the host while you test by hand.

## Build / load
```powershell
python headmaster\build.py        # compiles with Burp's bundled JRE, runs the self-check, writes HeadMaster.jar
```
Burp > Extensions > Add > Java > `HeadMaster.jar`.

Layout check without Burp (renders the tab with sample data to a PNG, headless):
```powershell
& "$env:LOCALAPPDATA\Programs\BurpSuitePro\jre\bin\java.exe" -ea -Djava.awt.headless=true -cp "headmaster\out;$env:LOCALAPPDATA\Programs\BurpSuitePro\burpsuite.jar" HeadMaster shot.png
```

## Use
1. Load the jar, browse the target through the proxy so its host shows up, tick it in **HeadMaster**.
2. Click **Add rule** in the Next steps list. It creates the Burp session handling rule for you (see below); or add it
   by hand: Settings > Sessions > Session handling rules > Add > Rule actions > Add > **Invoke a Burp extension >
   HeadMaster**. It must be the rule's **only** action: Burp applies session handling rules to crawl and audit scans
   only when the rule consists solely of "Set a specific cookie or parameter value" and/or "Invoke a Burp extension"
   actions. Tools scope: Scanner (+ Repeater/Intruder, and Proxy if the flag header should also go on browser
   traffic); put the rule **last**.
3. Log in (MFA included) through the Burp browser; the tab lists the captured cookie.
4. Dashboard > New scan > Crawl and audit.

**State banner (top of the tab):** a gentle yellow pulse on the banner and **Add rule** when the rule is missing, grey "OFF" when disabled; orange "LIVE: modifying Scanner
requests to <hosts> - following cookies [...], headers [...], setting [...]" only when the Burp rule is enabled
**and** at least one host is ticked. The banner reads the rule's real state from Burp every 2 s, so it also reflects
changes made in Settings > Sessions.

**Step 3 button (inline in Next steps):** finds the HeadMaster rule by name in Burp's session handling rules.
- No rule yet: **Add rule** appends one at the end of the list, enabled, with "Invoke a Burp extension > HeadMaster" as
  its only action, Tools = Scanner and URLs = all (HeadMaster itself only touches the ticked hosts).
- Rule present: **Enable** / **Disable** flips only that rule's `enabled` flag.

**Rule applies to (checkboxes under the button):** the same eight Tools-scope boxes as in Burp's rule dialog
(Target, Scanner, Intruder, Repeater, Sequencer, Burp AI, Extensions, Proxy). They show the rule's real scope, follow
edits made in Settings > Sessions (polled every 2 s), write your ticks back into the rule, and are greyed out unless
the rule is enabled (or while a change is being written). **Extensions, Intruder and Repeater turn yellow when
ticked**, with the reason in their tooltip (also shown before ticking): their requests often carry a cookie someone
chose on purpose (Autorize sends a low-privilege user's cookie as "Extensions"; Repeater and Intruder carry whatever
account you set by hand), and HeadMaster would replace it with your captured session, so other-account and
access-control tests would run as you. For a scan keep Scanner ticked, add Proxy only if the flag header should
also go on browser traffic, and untick the rest before running Autorize or another-account tests.

**Tab dot:** while another Burp tab is showing, HeadMaster's tab gets a red dot for a new host seen in Proxy, the
first session capture, a failed injection or rule write, or a change of the rule's state; hover it for the reason.
Opening the tab clears it.

**Is it firing?** The status line is one selectable text field (select and copy it like any text; it isn't rewritten
while you have text selected in it) and its counters refresh once a second. It reads: `rule called Nx, applied to M, last <time host/path> [rule] -> <headers set>`. *Called* = Burp ran
the HeadMaster rule on a request (its Tools scope matched); *applied* = that request was for a ticked host, so
HeadMaster changed it. `not called yet` means the rule's scope doesn't cover that traffic; `called ... no request was
for a ticked host` means the host box isn't ticked. Burp's Proxy history may show the request the browser sent
rather than the modified one; Logger shows what went on the wire.

Changes to the rule re-import the rules list through Burp's project-options import and then re-read it to confirm. If the list
changed in any other way than intended, the previous list is restored and the status line says so. A rule you made
yourself (found by the name "HeadMaster") is never duplicated.

## Example pattern this was built from
An internal web app behind OIDC SSO + MFA that issues a single HttpOnly signed `session` cookie (Flask-style:
`_permanent`, payload with last-seen / login times), re-issued on nearly every response (~250 sets / ~80 distinct
values over ~65 minutes of browsing). Requests carrying cookies up to ~40 minutes old were still accepted, so the
server is stale-tolerant, but the cookie must keep being refreshed or it eventually dies. Config that fits: tick the
app host, follow `session`, no headers, learn from Proxy + Scanner; keep the SSO / MFA hosts unticked and exclude the
logout endpoint from the scan.

## Known limits
- Keyed by name only (one target host per assessment).
- A host row you delete will not be auto-re-added until the extension is reloaded.
- Apps that invalidate the *previous* cookie on rotation race with parallel scan threads; set the scan resource pool
  to 1 concurrent request there.
- Learning from Scanner: a stale request answered with a fresh anonymous cookie on a 200/302 would still overwrite a
  good value; if that happens, untick Scanner and learn from Proxy only.
- Query rules touch URL parameters only; body parameters (form / JSON) are reached with a Body Replace.
- Self-checked: cookie merge, static-header parser, host table model, rule JSON status/toggle/create (incl. a
  byte-exact round trip of a real Burp export), Freeze, the rules text format / templates / saving. Header injection
  and the Rules table were also verified on the wire in Burp (set / remove / replace on header, cookie, query and body,
  nested templates, counter, and a body change keeping Content-Length right).

> Rules apply to **every** ticked host, including one you are scanning. Remove or untick test rules before a real run.
