import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.*;
import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingAction;
import burp.api.montoya.http.sessions.SessionHandlingActionData;
import burp.api.montoya.persistence.PersistedObject;

import burp.api.montoya.core.ByteArray;

import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseEvent;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import java.util.zip.InflaterInputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Collectors;

/**
 * Generic header tool for assessments, applied by one session handling action ("HeadMaster"):
 *  1. static headers: set/add or remove fixed headers (e.g. a pentest-traffic flag) on every in-scope request;
 *  2. followed cookies/headers: remember the newest value and write it into outgoing requests. Values are
 *     learned from Set-Cookie + response headers of the chosen tools, and from what proxied clients (e.g. the
 *     Burp browser) send, so an already-logged-in browser session is picked up on its next request.
 * "In scope" is a table of host regexes with checkboxes; hosts seen in Proxy traffic are added unticked.
 * Wire it up: Settings > Sessions > Session handling rules > Add > "Invoke a Burp extension" >
 * "HeadMaster" (that must be the rule's ONLY action, or Burp skips it for crawl/audit); set the rule's
 * tool scope (Scanner/Repeater/Proxy...) and URL scope. Put it LAST.
 */
public class HeadMaster implements BurpExtension, HttpHandler, SessionHandlingAction {
    // ponytail: keyed by name only (one target host per assessment), add host to key if needed.
    // HM-09: cookies/headers are identified by NAME ONLY — no Domain/Path/Secure metadata is stored, so two same-name
    // cookies scoped to different paths collapse to one (the caller warns via hasDuplicateCookieNames). What keeps a
    // `Secure` cookie from leaking is HM-01's TLS guard in inject(), not cookie-attribute matching here.
    // TODO(followup): full RFC cookie-scope metadata (store Domain/Path/Secure + scheme/host/path matching).
    /** `at` = when the value last CHANGED; a frozen value is never replaced by what the app sends or sets later. */
    private record Val(String value, long at, String host, boolean frozen) {
        Val(String value, long at, String host) { this(value, at, host, false); }
    }
    private static final class Session {
        final Map<String, Val> cookies = new ConcurrentHashMap<>();
        final Map<String, Val> headers = new ConcurrentHashMap<>();
        // HM-03: last capture source ("response"/"proxy-request") per "kind\0name", in-memory only (never persisted);
        // used solely to warn when a value is overwritten from a different source.
        final Map<String, String> source = new ConcurrentHashMap<>();
    }

    // A single volatile swap publishes the policy and its matching jars together.
    private static final class Sessions {
        final String policy;
        final Map<String, String> groups = new HashMap<>();
        final Map<String, Session> jars = new ConcurrentHashMap<>();

        Sessions(String policy) {
            this.policy = policy;
            if (policy.equals("legacy") || policy.equals("isolated")) return;
            if (!policy.startsWith("groups\n")) throw new IllegalArgumentException("Unknown session mode");
            for (String line : policy.substring(7).lines().toList()) {
                if (line.isBlank()) continue;
                String[] hosts = line.trim().toLowerCase(Locale.ROOT).split("[,\\s]+");
                if (hosts.length < 2) throw new IllegalArgumentException("Each group needs at least two hosts.");
                for (String h : hosts) {
                    if (!h.matches("[a-z0-9_-]+(?:\\.[a-z0-9_-]+)*"))
                        throw new IllegalArgumentException("Use exact hostnames without ports or wildcards: " + h);
                    if (groups.putIfAbsent(h, hosts[0]) != null)
                        throw new IllegalArgumentException("Duplicate host: " + h);
                }
            }
        }

        String key(String host) {
            String h = host.toLowerCase(Locale.ROOT);
            return policy.equals("legacy") ? "" : groups.getOrDefault(h, h);
        }
        Session forHost(String host) {
            return jars.computeIfAbsent(key(host), k -> new Session());
        }
        int count(boolean cookies) {
            return jars.values().stream().mapToInt(j -> (cookies ? j.cookies : j.headers).size()).sum();
        }
        boolean captured() { return jars.values().stream().anyMatch(j -> !j.cookies.isEmpty() || !j.headers.isEmpty()); }
        String dump() {
            var out = new StringBuilder();
            new TreeMap<>(jars).values().forEach(j -> out.append(dumpJar(j.cookies, j.headers)));
            return out.toString();
        }
        // Each saved row already records its source. Never fan out a shared value on split.
        void restore(String dump) {
            loadRows(dump, (cookie, name, v) -> {
                Session j = forHost(v.host());
                (cookie ? j.cookies : j.headers).merge(name, v, (a, b) ->
                        a.frozen() != b.frozen() ? (a.frozen() ? a : b) : a.at() >= b.at() ? a : b);
            });
        }
    }

    private volatile Sessions sessions = new Sessions("isolated");
    private final JButton sharing = new JButton("Sessions: per host");

    private void updateSharingLabel() {
        sharing.setText("Sessions: " + (sessions.policy.equals("legacy") ? "Shared (legacy)"
                : sessions.groups.isEmpty() ? "per host" : "host groups"));
    }

    private void configureSharing() {
        var legacy = new JCheckBox("Share across ALL ticked hosts (legacy)", sessions.policy.equals("legacy"));
        var text = new JTextArea(sessions.policy.startsWith("groups\n") ? sessions.policy.substring(7) : "", 7, 42);
        text.setEnabled(!legacy.isSelected());
        legacy.addActionListener(e -> text.setEnabled(!legacy.isSelected()));
        Object[] form = {legacy, "Leave blank for per-host isolation. One group per line, exact names only.",
                "Example: app.example.org, api.example.org", new JScrollPane(text),
                "Groups share all captured cookies and followed headers. Scope still applies.",
                "Splitting keeps values at their recorded source. Merging keeps frozen values, then newest."};
        while (JOptionPane.showConfirmDialog(sharing, form, "Session sharing",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            try {
                String lines = text.getText().strip();
                var next = new Sessions(legacy.isSelected() ? "legacy" : lines.isEmpty() ? "isolated" : "groups\n" + lines);
                if (next.policy.equals(sessions.policy)) return;
                next.restore(sessions.dump());
                if (next.count(true) + next.count(false) < sessions.count(true) + sessions.count(false)) {
                    if (JOptionPane.showConfirmDialog(sharing, "Merging will discard duplicate values. Continue?",
                            "Session conflicts", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
                    // Traffic may have changed while the confirmation was open.
                    next = new Sessions(next.policy);
                    next.restore(sessions.dump());
                }
                if (capTable.isEditing()) capTable.getCellEditor().cancelCellEditing();
                capTable.clearSelection();
                store.setString("sessionPolicy", next.policy);
                sessions = next;
                updateSharingLabel();
                rebuild();
                return;
            } catch (IllegalArgumentException ex) {
                JOptionPane.showMessageDialog(sharing, ex.getMessage(), "Invalid group", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private volatile Set<String> names = Set.of();  // cookies to follow; empty = every cookie
    private volatile Map<String, String> hdrs = Map.of(); // headers to follow: lower-case -> configured casing
    private volatile boolean allowHttpInject;       // HM-01: opt-in to put the followed session on plaintext HTTP (unsafe)
    private volatile boolean capturePaused;         // HM-03: while true, learn nothing new (scope discovery still runs)
    private volatile boolean warnedDupCookie;       // HM-09: the same-name-cookie ambiguity is flagged once, not per request
    private volatile List<String[]> statics = List.of();   // {name, value}; value null = remove header
    private int staticBad;                                  // static-header lines that were not usable
    // Counter invariant: hostMatched == changed + unchanged + (inject-level throws). A PER-RULE failure bumps `failed` but
    // the request still finishes and lands in changed/unchanged; only an inject-level throw skips changed/unchanged. So
    // `failed` is an independent tally of rule/inject errors, NOT a fourth bucket of hostMatched.
    private final java.util.concurrent.atomic.AtomicLong calls = new java.util.concurrent.atomic.AtomicLong();       // Burp ran the rule
    private final java.util.concurrent.atomic.AtomicLong hostMatched = new java.util.concurrent.atomic.AtomicLong(); // ...on a ticked host (inject ran)
    private final java.util.concurrent.atomic.AtomicLong changed = new java.util.concurrent.atomic.AtomicLong();     // ...and the final request really differed (HM-06)
    private final java.util.concurrent.atomic.AtomicLong unchanged = new java.util.concurrent.atomic.AtomicLong();   // ...but nothing actually changed
    private volatile String lastApplied = "";
    private final java.util.concurrent.atomic.AtomicLong failed = new java.util.concurrent.atomic.AtomicLong();
    private volatile String lastError = "";
    private volatile Set<ToolType> learn = Set.of();
    private volatile List<RRule> rules = List.of();         // the enabled, valid rules of the Rules table, in order
    private final java.util.concurrent.atomic.AtomicLong ruleCounter = new java.util.concurrent.atomic.AtomicLong();
    private volatile List<Rule> scope = List.of();         // snapshot of the host table; nothing ticked = inactive
    // ponytail: hosts already considered for auto-discovery; a row the user deletes stays gone until reload
    private final Set<String> seen = ConcurrentHashMap.newKeySet();

    private static final ToolType[] TOOLS = {ToolType.PROXY, ToolType.SCANNER, ToolType.REPEATER,
            ToolType.INTRUDER, ToolType.EXTENSIONS};

    private MontoyaApi api;
    private PersistedObject store;
    private final HostModel hosts = new HostModel();
    private final JTable hostTable = new JTable(hosts);
    private final RulesModel rulesModel = new RulesModel();
    private final JTable rulesTable = new JTable(rulesModel);
    private final JTextField namesF = new JTextField(30), hdrsF = new JTextField(30);
    private final JTextArea staticF = new JTextArea(3, 40);
    private final JCheckBox allowHttpBox = new JCheckBox("Inject session on plaintext HTTP (unsafe)"); // HM-01
    private final JToggleButton pauseBtn = new JToggleButton("Pause capture");  // HM-03
    private final JToggleButton revealBtn = new JToggleButton("Reveal values"); // HM-12
    private boolean revealValues;               // HM-12: captured values are masked in the table until this is on
    private final Map<ToolType, JCheckBox> toolBoxes = new EnumMap<>(ToolType.class);
    private final CapModel caps = new CapModel();
    private final JTable capTable = new JTable(caps);           // captured cookies/headers, live
    private final JTextArea decoded = new JTextArea(6, 60);     // decoded view of the selected value
    private final JLabel toolWarn = new JLabel(" ");            // shown while a risky "Learn from" tool is ticked
    private final JButton[] capBtns = new JButton[5];           // Copy, Decoder, Freeze, Remove, Select all
    private boolean unloaded;
    private final javax.swing.Timer statusTimer = new javax.swing.Timer(1000, e -> tickStatus());

    private void tickStatus() {
        renderStatus();
        if (rule.state() == RuleState.ABSENT && !ruleBusy) {
            pulseBright = !pulseBright;
            paintMissingRule();
        }
    }
    private final javax.swing.Timer rebuildTimer = new javax.swing.Timer(150, e -> rebuild());
    private final JTextField status = new JTextField(); // read-only but selectable; fixed layout, so no re-layout flicker
    private String statusBase = "";                          // the part that changes on user action
    private final JLabel banner = new JLabel(" ");              // big on/off state, so "is it rewriting my traffic?" is obvious
    private final JLabel[] steps = new JLabel[5];               // the "Next steps" checklist rows
    private boolean pulseBright;
    private final JButton ruleBtn = new JButton("Add rule");  // inline in step 3
    private final Map<String, JCheckBox> scopeBoxes = new LinkedHashMap<>(); // the rule's Tools scope, under step 3
    private volatile boolean ruleBusy;                                      // a rule change is being written to Burp
    private volatile RuleInfo rule = new RuleInfo(RuleState.ABSENT, "");
    private java.util.concurrent.ScheduledExecutorService poller;
    private volatile boolean pollFailed; // HM-06(d): read on the EDT (guide) and written on the poll thread
    private boolean polled;      // the rule has been read at least once
    private boolean hadCaptured; // a session was already captured (so only the first capture raises the dot)
    private boolean loaded;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.store = api.persistence().extensionData(); // per-project => per-assessment
        api.extension().setName("HeadMaster");
        api.userInterface().registerSuiteTab("HeadMaster", buildUi());
        apply();
        api.http().registerHttpHandler(this);
        api.http().registerSessionHandlingAction(this);
        seedFromHistory();
        startRulePoller();
        api.extension().registerUnloadingHandler(() -> {
            stopTimers();
            poller.shutdownNow();
        });
    }

    /** Hosts already in Proxy history show up (unticked) without having to browse again. Off the EDT: history can be big. */
    private void seedFromHistory() {
        var t = new Thread(() -> {
            try {
                for (var h : api.proxy().history()) {
                    String host = h.httpService().host();
                    if (seen.add(host.toLowerCase()) && !knownHost(host))
                        SwingUtilities.invokeLater(() -> hosts.add(false, host));
                }
            } catch (Exception e) {
                api.logging().logToError("history seed failed: " + e);
            }
        }, "HeadMaster-seed");
        t.setDaemon(true);
        t.start();
    }

    // ---- learn: newest value wins ------------------------------------------------------------
    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived r) {
        // 401/403: the app answers an unauthenticated request with a fresh anonymous cookie; never learn that one.
        // TLS gate (parity with HM-01): a plaintext response can be forged by a network attacker, so don't let it seed the
        // jar that then feeds HTTPS scans (session fixation). The HTTP opt-in lifts this for a genuinely HTTP-only target.
        String host = r.initiatingRequest().httpService().host();
        if (learn.contains(r.toolSource().toolType()) && inScope(host) && !capturePaused
                && (r.initiatingRequest().httpService().secure() || allowHttpInject)
                && r.statusCode() != 401 && r.statusCode() != 403) {
            Session session = sessions.forHost(host);
            synchronized (session) { // HM-10: publish this response's cookies and followed headers together, so injection
                var jar = session.cookies; //       never reads a new cookie without its matching header (full snapshot swap deferred)
                for (Cookie c : r.cookies()) {
                    if (!wanted(c.name())) continue;
                    boolean dead = c.value().isEmpty()
                            || c.expiration().map(e -> e.isBefore(ZonedDateTime.now())).orElse(false);
                    if (dead) jar.computeIfPresent(c.name(), (k, old) -> old.frozen() ? old : null); // frozen: logout can't drop it
                    else learnValue(session, true, c.name(), c.value(), host, "response");
                    api.logging().logToOutput((dead ? "drop " : "set  ") + c.name() + " <- " + r.toolSource().toolType());
                }
                learnHeaders(r.headers(), host, session, "response");
            }
            refresh();
        }
        return ResponseReceivedAction.continueWith(r);
    }

    /** Proxy requests (any proxied client, incl. the Burp browser) are read; other tools' requests carry values WE injected. */
    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
        if (r.toolSource().isFromTool(ToolType.PROXY)) {
            String host = r.httpService().host();
            if (seen.add(host.toLowerCase()) && !knownHost(host))
                SwingUtilities.invokeLater(() -> { hosts.add(false, host); attention("new host seen in Proxy: " + host); });
            // TLS gate (parity with HM-01): don't learn a session from a plaintext request unless the HTTP opt-in is on.
            if (learn.contains(ToolType.PROXY) && inScope(host) && !capturePaused
                    && (r.httpService().secure() || allowHttpInject)) {
                String cookieHdr = r.headerValue("Cookie");
                if (!warnedDupCookie && hasDuplicateCookieNames(cookieHdr)) { // HM-09: name-only identity keeps the last of two
                    warnedDupCookie = true;
                    attention("duplicate same-name cookie in a request: HeadMaster keys by name only and keeps the last");
                    trace("duplicate same-name cookie seen (name-only identity cannot tell scoped duplicates apart)");
                }
                Session session = sessions.forHost(host);
                synchronized (session) { // HM-10: cookie + followed headers from one request are learned together
                    parse(cookieHdr).forEach((n, v) -> { if (wanted(n)) learnValue(session, true, n, v, host, "proxy-request"); });
                    learnHeaders(r.headers(), host, session, "proxy-request");
                }
                refresh();
            }
        }
        return RequestToBeSentAction.continueWith(r);
    }

    private void learnHeaders(List<HttpHeader> hs, String host, Session session, String src) {
        for (HttpHeader h : hs) {
            String k = h.name().toLowerCase();
            if (hdrs.containsKey(k)) learnValue(session, false, k, h.value(), host, src);
        }
    }

    /**
     * Learn one value, warning (HM-03) when it overwrites a DIFFERENT value that came from another host or capture
     * source (e.g. a Proxy request clobbering a response-learned cookie) — the classic "other account / stale response
     * overwrote my good session" footgun. Detection only: the value is still taken (never blocked).
     */
    // TODO(followup) Slice C: promote-on-validated-auth, Recapture-from-selected-exchange, Validate-with-response-matcher,
    // and an explicit Renew/refresh flow. This minimum only warns on a suspicious overwrite; it never auto-promotes.
    private void learnValue(Session s, boolean cookie, String name, String value, String host, String src) {
        var jar = cookie ? s.cookies : s.headers;
        String sKey = (cookie ? "cookie\0" : "header\0") + name;
        if (overwriteWarn(jar.get(name), value, host, s.source.get(sKey), src)) {
            attention("value for " + name + " changed (source=" + src + ")");
            trace("value for " + name + " changed (host " + jar.get(name).host() + "->" + host + ", source=" + src + ")");
        }
        put(jar, name, value, host);
        Val now = jar.get(name);
        if (now != null && now.value().equals(value)) s.source.put(sKey, src); // record where the stored value came from
    }

    /** Is replacing `old` with a value from (host, src) the kind of overwrite worth warning about (HM-03)? Pure, self-checked. */
    static boolean overwriteWarn(Val old, String newValue, String host, String prevSrc, String src) {
        if (old == null || old.frozen() || old.value().equals(newValue)) return false; // nothing meaningfully replaced
        return !old.host().equalsIgnoreCase(host) || (prevSrc != null && !prevSrc.equals(src));
    }

    /** A Cookie header carrying two entries of the same name; parse() keeps only the last. HM-09: name-only identity
     *  cannot distinguish same-name cookies scoped to different paths/domains, so the caller flags it once. Pure. */
    static boolean hasDuplicateCookieNames(String cookieHeader) {
        if (cookieHeader == null) return false;
        var seen = new HashSet<String>();
        for (String p : cookieHeader.split(";\\s*")) {
            int i = p.indexOf('=');
            if (i > 0 && !seen.add(p.substring(0, i).trim())) return true;
        }
        return false;
    }

    /** Store a value; an unchanged value keeps its old entry, so "Updated" means "last changed". */
    private static void put(Map<String, Val> m, String key, String value, String host) {
        m.compute(key, (k, old) -> old != null && (old.frozen() || old.value().equals(value))
                ? old : new Val(value, System.currentTimeMillis(), host));
    }

    /**
     * The captured values, one "kind TAB name TAB changed-at TAB host TAB base64(value)" line each, so a reload of the
     * extension (or Burp) doesn't lose the session. Kept in the project file, where the same values already live in Proxy history.
     */
    static String dumpJar(Map<String, Val> cookies, Map<String, Val> headers) {
        var sb = new StringBuilder();
        for (var m : List.of(cookies, headers))
            m.forEach((k, v) -> sb.append(m == cookies ? "cookie" : "header").append('\t').append(k).append('\t').append(v.at())
                    .append('\t').append(v.host()).append('\t')
                    .append(Base64.getEncoder().encodeToString(v.value().getBytes(StandardCharsets.UTF_8)))
                    .append('\t').append(v.frozen() ? '1' : '0').append('\n'));
        return sb.toString();
    }

    static void loadJar(String dump, Map<String, Val> cookies, Map<String, Val> headers) {
        loadRows(dump, (cookie, name, v) -> (cookie ? cookies : headers).put(name, v));
    }

    private interface SavedRow { void accept(boolean cookie, String name, Val value); }

    private static void loadRows(String dump, SavedRow sink) {
        for (String line : dump.split("\n")) {
            String[] f = line.split("\t", -1);
            if (f.length != 5 && f.length != 6) continue;
            try {
                sink.accept(f[0].equals("cookie"), f[1],
                        new Val(utf8(Base64.getDecoder().decode(f[4])), Long.parseLong(f[2]), f[3],
                                f.length == 6 && f[5].equals("1")));
            } catch (IllegalArgumentException e) { /* damaged line: skip it */ }
        }
    }

    private static Map<String, String> values(Map<String, Val> m) {
        var out = new LinkedHashMap<String, String>();
        m.forEach((k, v) -> out.put(k, v.value()));
        return out;
    }

    // ---- inject: session handling action ------------------------------------------------------
    @Override
    public String name() { return "HeadMaster"; }

    @Override
    public ActionResult performAction(SessionHandlingActionData d) {
        var req = d.request();
        calls.incrementAndGet();
        if (!inScope(req.httpService().host())) {
            trace("rule hook skipped " + req.httpService().host() + req.pathWithoutQuery() + ": host not ticked");
            return ActionResult.actionResult(req);
        }
        return ActionResult.actionResult(inject(req, "rule"));
    }

    private final java.util.concurrent.atomic.AtomicLong traced = new java.util.concurrent.atomic.AtomicLong();

    /** One line in the extension's Output tab (Burp can save that to a file): the first 60 events, then every 50th. */
    private void trace(String line) {
        long n = traced.incrementAndGet();
        if (n <= 60 || n % 50 == 0) api.logging().logToOutput("#" + n + " " + java.time.LocalTime.now().withNano(0) + " " + line);
    }

    /** Burp's withUpdatedHeader only changes a header that already exists (it never adds one), so add when absent. */
    private static HttpRequest setHeader(HttpRequest r, String name, String value) {
        return r.hasHeader(name) ? r.withUpdatedHeader(name, value) : r.withAddedHeader(name, value);
    }

    /** Whether HeadMaster's own FOLLOWED session (cookies + headers) may be injected: only over TLS, unless the operator
     *  opted in to plaintext. Statics are NOT gated by this (the operator typed those). Pure, self-checked (HM-01). */
    static boolean injectFollowed(boolean secure, boolean allowHttp) { return secure || allowHttp; }

    /** Statics, followed cookies and followed headers onto a request; `via` says which Burp hook called us. */
    private HttpRequest inject(HttpRequest in, String via) {
        var req = in;
        hostMatched.incrementAndGet(); // reached only for ticked hosts (performAction gates on inScope)
        try {
            var notes = new ArrayList<String>(); // things a header diff can't show: the plaintext skip, query/body rules
            for (String[] s : statics)            // statics stay independent of the TLS guard
                req = s[1] == null ? req.withRemovedHeader(s[0]) : setHeader(req, s[0], s[1]);
            Session session = sessions.forHost(in.httpService().host());
            Map<String, String> cookieVals, hdrVals;
            synchronized (session) { // HM-10: read cookies and headers together, one consistent capture per request
                cookieVals = values(session.cookies);
                hdrVals = values(session.headers);
            } // TODO(followup): full immutable-session-snapshot swap (one atomic publish of the whole jar).
            // HM-01: don't put the FOLLOWED session (captured cookies/headers) on a plaintext request — it would leak the
            // cookie/token in the clear. We only withhold HeadMaster's own followed values; a cookie the request already
            // carries is left untouched. Statics stay independent (the operator typed those literal values). When withheld,
            // rules also will not resolve ${cookie:}/${header:} from the captured jars (see applyRules), so a rule cannot
            // smuggle a captured secret onto HTTP either; the opt-in lifts both.
            boolean followed = injectFollowed(in.httpService().secure(), allowHttpInject);
            if (followed) {
                if (!cookieVals.isEmpty())
                    req = setHeader(req, "Cookie", merge(req.headerValue("Cookie"), cookieVals));
                for (var e : hdrVals.entrySet()) {
                    String configured = hdrs.get(e.getKey());
                    if (configured != null) req = setHeader(req, configured, e.getValue());
                }
            } else if (!cookieVals.isEmpty() || !hdrVals.isEmpty()) {
                notes.add("skipped: plaintext"); // visible in the activity summary; enable the HTTP opt-in to override
                trace("withheld followed session on plaintext " + in.httpService().host() + in.pathWithoutQuery()
                        + " (tick \"Inject session on plaintext HTTP\" to override)");
            }
            req = applyRules(req, notes, session, followed); // followed=false also denies rules the captured jars (HM-01 parity)
            // HM-06: the summary and counters describe the FINAL request, not every step we tried. A header set then removed
            // by a later rule is absent from the diff; a value injected but identical to what was there is not counted.
            var set = new ArrayList<>(headerChanges(headerPairs(in), headerPairs(req)));
            set.addAll(notes);
            boolean diff = !Arrays.equals(in.toByteArray().getBytes(), req.toByteArray().getBytes());
            (diff ? changed : unchanged).incrementAndGet();
            if (diff)
                lastApplied = java.time.LocalTime.now().withNano(0) + " " + req.httpService().host() + req.pathWithoutQuery() + " [" + via
                        + "] -> " + (set.isEmpty() ? "changed" : String.join(", ", set));
            trace((diff ? "modified" : "unchanged") + " [" + via + "] " + req.httpService().host() + req.pathWithoutQuery()
                    + " | statics=" + statics.size() + " cookies=" + cookieVals.size() + " headers=" + hdrVals.size());
            return req;
        } catch (RuntimeException e) { // Burp swallows an exception from here; show it instead of silently doing nothing
            failed.incrementAndGet();
            lastError = e.toString();
            api.logging().logToError("HeadMaster could not modify a request: " + e);
            attention("could not modify a request: " + e);
            return in;
        }
    }

    private static List<String[]> headerPairs(HttpRequest r) {
        return r.headers().stream().map(h -> new String[]{h.name(), h.value()}).toList();
    }

    /** How the final request's headers differ from the input's: "Name" when a header was added or changed, "-Name" when
     *  removed (case-insensitive name match, final casing reported). Pure, so HM-06's "reflects the final request" is
     *  self-checked without constructing an HttpRequest. */
    static List<String> headerChanges(List<String[]> before, List<String[]> after) {
        var b = groupHeaders(before);
        var a = groupHeaders(after);
        var out = new ArrayList<String>();
        a.forEach((k, v) -> { if (!v.equals(b.get(k))) out.add(headerCasing(after, k)); }); // added or value-changed
        b.forEach((k, v) -> { if (!a.containsKey(k)) out.add("-" + headerCasing(before, k)); }); // removed outright
        return out;
    }

    private static LinkedHashMap<String, List<String>> groupHeaders(List<String[]> hs) {
        var m = new LinkedHashMap<String, List<String>>();
        for (String[] h : hs) m.computeIfAbsent(h[0].toLowerCase(Locale.ROOT), k -> new ArrayList<>()).add(h[1]);
        return m;
    }

    private static String headerCasing(List<String[]> hs, String lower) {
        for (String[] h : hs) if (h[0].toLowerCase(Locale.ROOT).equals(lower)) return h[0];
        return lower;
    }

    static Map<String, String> parse(String cookieHeader) {
        Map<String, String> m = new LinkedHashMap<>();
        if (cookieHeader != null)
            for (String p : cookieHeader.split(";\\s*")) {
                int i = p.indexOf('=');
                if (i > 0) m.put(p.substring(0, i).trim(), p.substring(i + 1));
            }
        return m;
    }

    /** Existing Cookie header with jar values overriding/adding by name. Pure, so it can be self-checked. */
    static String merge(String existing, Map<String, String> jar) {
        Map<String, String> m = parse(existing);
        m.putAll(jar);
        return m.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining("; "));
    }

    /** One rule per line: "Name: value" sets/adds, "-Name" removes. Blank lines and '#' comments are skipped. */
    static List<String[]> parseStatics(String text) {
        var out = new ArrayList<String[]>();
        for (String line : text.split("\\R")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("-")) {
                if (line.length() > 1) out.add(new String[]{line.substring(1).trim(), null});
                continue;
            }
            int i = line.indexOf(':');
            if (i > 0) out.add(new String[]{line.substring(0, i).trim(), line.substring(i + 1).trim()});
        }
        return out;
    }

    /** Non-comment lines parseStatics could not use (no "Name:" and no leading "-"). Shown, never silently dropped. */
    static int ignoredStatics(String text) {
        long lines = text.lines().map(String::trim).filter(l -> !l.isEmpty() && !l.startsWith("#")).count();
        return (int) lines - parseStatics(text).size();
    }

    /** Plain hostnames and "*.domain" globs become regexes; anything else is assumed to already be one. */
    static String toRegex(String s) {
        s = s.trim();
        return s.matches("[A-Za-z0-9._*-]+") ? s.replace(".", "\\.").replace("*", ".*") : s; // '_' is a plain host char, not a regex
    }

    // ---- rules engine: ordered Set / Remove / Replace on a header, cookie, query parameter or the body ----------
    enum RAct { SET, REMOVE, REPLACE }

    enum RTgt { HEADER, COOKIE, QUERY, BODY }

    /** `name` = header / cookie / parameter (unused for BODY), `match` = regex (REPLACE), `value` = template. */
    record RRule(boolean on, RAct act, RTgt tgt, String name, String match, String value) {
        /** Why this rule cannot work, or null. A rule with a problem is kept in the table but never applied. */
        String problem() {
            if (tgt == RTgt.BODY && act != RAct.REPLACE) return "Body supports Replace only.";
            if (tgt != RTgt.BODY && name.isBlank()) return "A " + tgt.name().toLowerCase() + " rule needs a name.";
            if (act == RAct.REPLACE) {
                if (match.isEmpty()) return "Replace needs a regex to match.";
                try { Pattern.compile(match); } catch (PatternSyntaxException e) { return "Bad regex: " + e.getDescription(); }
            }
            return null;
        }

        String label() { return act.name().charAt(0) + act.name().substring(1).toLowerCase() + " " + tgt.name().toLowerCase()
                + (name.isEmpty() ? "" : " " + name); }
    }

    /** Human text, one rule per line (Paste): "SET HEADER X-A = v", "REMOVE COOKIE c", "REPLACE QUERY q /re/ = repl". */
    static RRule parseRule(String line) {
        String[] p = line.trim().split("\\s+", 3);
        if (p.length < 2) return null;
        RAct a;
        RTgt t;
        try { a = RAct.valueOf(p[0].toUpperCase()); t = RTgt.valueOf(p[1].toUpperCase()); } catch (IllegalArgumentException e) { return null; }
        String rest = p.length > 2 ? p[2].trim() : "";
        String name = "", match = "", value = "";
        if (a == RAct.REMOVE) {
            name = rest;
        } else if (a == RAct.SET) {
            int i = rest.indexOf('=');
            if (i < 0) return null;
            name = rest.substring(0, i).trim();
            value = rest.substring(i + 1).trim();
        } else {
            int open = rest.indexOf('/');
            if (open < 0) return null;
            name = rest.substring(0, open).trim();
            var re = new StringBuilder();
            int e = open + 1;
            for (; e < rest.length(); e++) { // the regex ends at the first '/' that is not written \/
                char c = rest.charAt(e);
                if (c == '\\' && e + 1 < rest.length() && rest.charAt(e + 1) == '/') { re.append('/'); e++; }
                else if (c == '/') break;
                else re.append(c);
            }
            if (e >= rest.length()) return null;
            match = re.toString();
            String tail = rest.substring(e + 1).trim();
            if (!tail.startsWith("=")) return null;
            value = tail.substring(1).trim();
        }
        return new RRule(true, a, t, name, match, value);
    }

    static String ruleText(RRule r) {
        var sb = new StringBuilder(r.act() + " " + r.tgt());
        if (!r.name().isEmpty()) sb.append(' ').append(r.name());
        if (r.act() == RAct.REPLACE) sb.append(" /").append(r.match().replace("/", "\\/")).append("/ = ").append(r.value());
        else if (r.act() == RAct.SET) sb.append(" = ").append(r.value());
        return sb.toString();
    }

    /** Saved form: "on TAB act TAB target TAB b64(name) TAB b64(match) TAB b64(value)" per line (values may hold anything). */
    static String dumpRules(List<RRule> rs) {
        var sb = new StringBuilder();
        for (RRule r : rs) {
            sb.append(r.on() ? '1' : '0').append('\t').append(r.act()).append('\t').append(r.tgt());
            for (String f : new String[]{r.name(), r.match(), r.value()})
                sb.append('\t').append(Base64.getEncoder().encodeToString(f.getBytes(StandardCharsets.UTF_8)));
            sb.append('\n');
        }
        return sb.toString();
    }

    static List<RRule> loadRules(String dump) {
        var out = new ArrayList<RRule>();
        for (String line : dump.split("\n")) {
            String[] f = line.split("\t", -1);
            if (f.length != 6) continue;
            try {
                out.add(new RRule(f[0].equals("1"), RAct.valueOf(f[1]), RTgt.valueOf(f[2]), utf8(Base64.getDecoder().decode(f[3])),
                        utf8(Base64.getDecoder().decode(f[4])), utf8(Base64.getDecoder().decode(f[5]))));
            } catch (IllegalArgumentException e) { /* damaged line: skip it */ }
        }
        return out;
    }

    // Value templates (Generate and Transform): ${uuid} ${rand:N} ${epoch} ${epochms} ${iso} ${counter}
    // ${cookie:NAME} ${header:NAME} ${b64:X} ${unb64:X} ${url:X} ${unurl:X} ${sha256:X}; they nest: ${b64:${cookie:sid}}.
    private static final Pattern TOKEN = Pattern.compile("\\$\\{([A-Za-z0-9]+)(?::([^${}]*))?\\}");
    private static final SecureRandom RNG = new SecureRandom();

    /**
     * Expand the templates in `tpl`. With `replacement` the result is a regex replacement string: `$1` written by the
     * user keeps working, while everything a template produced is escaped. An unknown ${name} is left as it is.
     */
    static String expand(String tpl, UnaryOperator<String> cookie, UnaryOperator<String> header, long counter, boolean replacement) {
        String s = tpl;
        for (int depth = 0; depth < 20; depth++) { // innermost first: an outer token only matches once its argument is plain
            Matcher m = TOKEN.matcher(s);
            var sb = new StringBuilder();
            boolean any = false;
            while (m.find()) {
                any = true;
                String out = call(m.group(1), m.group(2) == null ? "" : unmark(m.group(2)), cookie, header, counter); // functions see real text
                String piece = out == null ? m.group().replace("$", "") // unknown: kept, visibly
                        : out.replace("$", "").replace("\\", ""); // produced text is never expanded again
                m.appendReplacement(sb, Matcher.quoteReplacement(piece));
            }
            if (!any) break;
            m.appendTail(sb);
            s = sb.toString();
        }
        return s.replace("", replacement ? "\\$" : "$").replace("", replacement ? "\\$" : "$")
                .replace("", replacement ? "\\\\" : "\\");
    }

    private static String unmark(String x) { return x.replace("", "$").replace("", "$").replace("", "\\"); }

    private static String call(String fn, String arg, UnaryOperator<String> cookie, UnaryOperator<String> header, long counter) {
        try {
            switch (fn) {
                case "uuid": return UUID.randomUUID().toString();
                case "rand": {
                    int n = arg.isBlank() ? 16 : Math.max(1, Math.min(256, Integer.parseInt(arg.trim())));
                    byte[] b = new byte[(n + 1) / 2];
                    RNG.nextBytes(b);
                    return HexFormat.of().formatHex(b).substring(0, n);
                }
                case "epoch": return Long.toString(System.currentTimeMillis() / 1000);
                case "epochms": return Long.toString(System.currentTimeMillis());
                case "iso": return Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString();
                case "counter": return Long.toString(counter);
                case "cookie": return nz(cookie.apply(arg));
                case "header": return nz(header.apply(arg));
                case "b64": return Base64.getEncoder().encodeToString(arg.getBytes(StandardCharsets.UTF_8));
                case "unb64": return utf8(b64(arg));
                case "url": return URLEncoder.encode(arg, StandardCharsets.UTF_8);
                case "unurl": return URLDecoder.decode(arg, StandardCharsets.UTF_8);
                case "sha256": return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(arg.getBytes(StandardCharsets.UTF_8)));
                default: return null;
            }
        } catch (IllegalArgumentException | NoSuchAlgorithmException e) {
            return arg; // e.g. ${unb64:not base64}: leave the text as it was
        }
    }

    /** Result of a regex replace, or null when the regex does not match (so the rule changes nothing). */
    static String replaceIn(String text, String regex, String replacement) {
        Matcher m = Pattern.compile(regex).matcher(text);
        return m.find() ? m.replaceAll(replacement) : null;
    }

    /** Apply the rules, in order, after the follow/static steps. Each rule is its own failure domain. `followed` is the
     *  HM-01 TLS gate: when false (plaintext, no opt-in) a rule's ${cookie:}/${header:} must NOT resolve from the captured
     *  jars, or a rule could place a captured secret on HTTP that HM-01 just withheld. It still reads what the request carries. */
    private HttpRequest applyRules(HttpRequest in, List<String> set, Session session, boolean followed) {
        var jar = session.cookies;
        var hdrJar = session.headers;
        var list = rules;
        if (list.isEmpty()) return in;
        long n = ruleCounter.incrementAndGet();
        var cur = new HttpRequest[]{in};
        UnaryOperator<String> cookieOf = nm -> { Val v = followed ? jar.get(nm) : null; return v != null ? v.value() : parse(cur[0].headerValue("Cookie")).get(nm); };
        UnaryOperator<String> headerOf = nm -> { Val v = followed ? hdrJar.get(nm.toLowerCase()) : null; return v != null ? v.value() : cur[0].headerValue(nm); };
        for (RRule r : list) {
            try {
                String v = r.act() == RAct.REMOVE ? "" : expand(r.value(), cookieOf, headerOf, n, r.act() == RAct.REPLACE);
                HttpRequest out = switch (r.tgt()) {
                    case HEADER -> ruleHeader(cur[0], r, v);
                    case COOKIE -> ruleCookie(cur[0], r, v);
                    case QUERY -> ruleQuery(cur[0], r, v);
                    case BODY -> ruleBody(cur[0], r, v);
                };
                // HM-06: header/cookie changes are reported by the final header diff; add a label only for the targets
                // that diff can't see (query string, body), so nothing is double-counted or reported if later undone.
                if (out != null) { cur[0] = out; if (r.tgt() == RTgt.QUERY || r.tgt() == RTgt.BODY) set.add(r.label()); }
            } catch (RuntimeException e) {
                failed.incrementAndGet();
                lastError = r.label() + ": " + e;
                api.logging().logToError("HeadMaster rule failed (" + r.label() + "): " + e);
                attention("rule failed: " + r.label());
            }
        }
        return cur[0];
    }

    private static HttpRequest ruleHeader(HttpRequest req, RRule r, String v) {
        switch (r.act()) {
            case SET: return setHeader(req, r.name(), v);
            case REMOVE: return req.hasHeader(r.name()) ? req.withRemovedHeader(r.name()) : null;
            default: {
                String cur = req.headerValue(r.name());
                String nv = cur == null ? null : replaceIn(cur, r.match(), v);
                return nv == null ? null : setHeader(req, r.name(), nv);
            }
        }
    }

    private static HttpRequest ruleCookie(HttpRequest req, RRule r, String v) {
        var map = parse(req.headerValue("Cookie"));
        switch (r.act()) {
            case SET: map.put(r.name(), v); break;
            case REMOVE: if (map.remove(r.name()) == null) return null; break;
            default: {
                String cur = map.get(r.name());
                String nv = cur == null ? null : replaceIn(cur, r.match(), v);
                if (nv == null) return null;
                map.put(r.name(), nv);
            }
        }
        return map.isEmpty() ? req.withRemovedHeader("Cookie") : setHeader(req, "Cookie", merge(null, map));
    }

    private static HttpRequest ruleQuery(HttpRequest req, RRule r, String v) {
        var type = HttpParameterType.URL;
        switch (r.act()) {
            case SET: { // Burp's update-only calls never add: pick by whether the parameter exists
                var p = HttpParameter.urlParameter(r.name(), v);
                return req.hasParameter(r.name(), type) ? req.withUpdatedParameters(p) : req.withAddedParameters(p);
            }
            case REMOVE: return req.hasParameter(r.name(), type) ? req.withRemovedParameters(req.parameter(r.name(), type)) : null;
            default: {
                String cur = req.parameterValue(r.name(), type);
                String nv = cur == null ? null : replaceIn(cur, r.match(), v);
                return nv == null ? null : req.withUpdatedParameters(HttpParameter.urlParameter(r.name(), nv));
            }
        }
    }

    private static HttpRequest ruleBody(HttpRequest req, RRule r, String v) {
        String nb = replaceIn(req.bodyToString(), r.match(), v);
        return nb == null ? null : req.withBody(nb);
    }

    // ---- host scope table --------------------------------------------------------------------
    private record Rule(boolean on, Pattern p) {}

    private static final class Row {
        boolean on;
        String pat;
        Pattern p; // null = invalid regex, never matches

        Row(boolean on, String text) { this.on = on; set(text); }

        void set(String text) {
            pat = toRegex(text);
            try { p = Pattern.compile(pat, Pattern.CASE_INSENSITIVE); } catch (Exception e) { p = null; }
        }
    }

    private boolean inScope(String host) {
        for (Rule r : scope) if (r.on() && r.p() != null && r.p().matcher(host).matches()) return true;
        return false;
    }

    private boolean knownHost(String host) { // matches any row, ticked or not
        for (Rule r : scope) if (r.p() != null && r.p().matcher(host).matches()) return true;
        return false;
    }

    @SuppressWarnings("serial")
    private final class HostModel extends AbstractTableModel {
        final List<Row> rows = new ArrayList<>(); // EDT only; handlers read the `scope` snapshot

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return 2; }
        @Override public String getColumnName(int c) { return c == 0 ? "In scope" : "Host / regex"; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : String.class; }
        @Override public boolean isCellEditable(int r, int c) { return true; }
        @Override public Object getValueAt(int r, int c) { return c == 0 ? rows.get(r).on : rows.get(r).pat; }

        @Override public void setValueAt(Object v, int r, int c) {
            if (c == 0) rows.get(r).on = (Boolean) v; else rows.get(r).set((String) v);
            fireTableRowsUpdated(r, r);
            changed();
        }

        void add(boolean on, String text) {
            if (text.trim().isEmpty()) return;
            rows.add(new Row(on, text));
            fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
            changed();
        }

        void setAll(boolean on) { rows.forEach(r -> r.on = on); fireTableDataChanged(); changed(); }

        /** Publish the snapshot the handlers read, persist, refresh the status line. */
        void changed() {
            scope = rows.stream().map(r -> new Rule(r.on, r.p)).toList();
            if (store != null)
                store.setString("hosts", rows.stream().map(r -> (r.on ? "1" : "0") + "\t" + r.pat)
                        .collect(Collectors.joining("\n")));
            long on = rows.stream().filter(r -> r.on && r.p != null).count();
            long bad = rows.stream().filter(r -> r.p == null).count();
            setStatus((on == 0 ? "INACTIVE (no host ticked)" : "active: " + on + " host rule(s)")
                    + (bad > 0 ? " | " + bad + " invalid regex" : "")
                    + (rules.isEmpty() ? "" : " | " + rules.size() + " rule(s)")
                    + (staticBad > 0 ? " | " + staticBad + " static header line(s) IGNORED: use \"Name: value\" or \"-Name\"" : ""));
            guide();
        }
    }

    private void loadHosts() {
        String saved = nz(store.getString("hosts"));
        if (saved.isEmpty() && !nz(store.getString("host")).isEmpty()) // pre-table single-regex setting
            hosts.rows.add(new Row(true, store.getString("host")));
        for (String line : saved.split("\\R")) {
            int t = line.indexOf('\t');
            if (t > 0) hosts.rows.add(new Row(line.charAt(0) == '1', line.substring(t + 1)));
        }
        hosts.fireTableDataChanged();
        hosts.changed();
    }

    private JComponent hostPanel() {
        hostTable.getColumnModel().getColumn(0).setMaxWidth(70);
        hostTable.setPreferredScrollableViewportSize(new Dimension(360, 200));

        var b = new JPanel(new GridLayout(0, 1, 0, 3));
        b.add(button("Add", e -> {
            String s = JOptionPane.showInputDialog(hostTable,
                    "Host or regex (e.g. app.example.com, *.example.com, or a regex):");
            if (s != null) hosts.add(true, s);
        }));
        b.add(button("Edit", e -> {
            int r = hostTable.getSelectedRow();
            if (r >= 0 && hostTable.editCellAt(r, 1)) hostTable.getEditorComponent().requestFocus();
        }));
        b.add(button("Remove", e -> {
            stopEditing();
            int[] sel = hostTable.getSelectedRows();
            for (int i = sel.length - 1; i >= 0; i--) {
                Row removed = hosts.rows.remove(sel[i]);
                // HM-07(a): forget it in the auto-discovery dedup set so later Proxy traffic rediscovers the host as a
                // fresh (unticked) row; without this a deleted host stays gone until the extension reloads.
                if (removed.p != null) seen.removeIf(h -> removed.p.matcher(h).matches());
            }
            hosts.fireTableDataChanged();
            hosts.changed();
        }));
        b.add(button("Up", e -> move(-1)));
        b.add(button("Down", e -> move(1)));
        b.add(button("Paste", e -> {
            try {
                var clip = Toolkit.getDefaultToolkit().getSystemClipboard();
                if (clip.isDataFlavorAvailable(DataFlavor.stringFlavor))
                    for (String line : ((String) clip.getData(DataFlavor.stringFlavor)).split("\\R")) hosts.add(true, line);
            } catch (Exception ex) {
                setStatus("paste failed: " + ex.getMessage());
            }
        }));
        b.add(button("Select all", e -> { stopEditing(); hosts.setAll(true); }));
        b.add(button("Select none", e -> { stopEditing(); hosts.setAll(false); }));

        var west = new JPanel(new BorderLayout());
        west.add(b, BorderLayout.NORTH);
        var p = new JPanel(new BorderLayout(8, 0));
        p.setBorder(BorderFactory.createTitledBorder("Hosts in scope"));
        p.add(west, BorderLayout.WEST);
        p.add(new JScrollPane(hostTable), BorderLayout.CENTER);
        p.add(new JLabel("Full-match regex, case-insensitive. Plain hosts and *.domain are converted; "
                + "Proxy-seen hosts appear unticked."), BorderLayout.SOUTH);
        return p;
    }

    @SuppressWarnings("serial")
    private final class RulesModel extends AbstractTableModel {
        private final String[] cols = {"On", "Action", "Target", "Name", "Match (regex)", "Value"};
        final List<RRule> rows = new ArrayList<>(); // EDT only; handlers read the `rules` snapshot

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : String.class; }
        @Override public boolean isCellEditable(int r, int c) { return c == 0; } // the rest is edited in the dialog

        @Override public Object getValueAt(int r, int c) {
            RRule x = rows.get(r);
            return switch (c) {
                case 0 -> x.on();
                case 1 -> x.act().name().charAt(0) + x.act().name().substring(1).toLowerCase();
                case 2 -> x.tgt().name().charAt(0) + x.tgt().name().substring(1).toLowerCase();
                case 3 -> x.name();
                case 4 -> x.match();
                default -> x.value();
            };
        }

        @Override public void setValueAt(Object v, int r, int c) {
            var x = rows.get(r);
            rows.set(r, new RRule((Boolean) v, x.act(), x.tgt(), x.name(), x.match(), x.value()));
            fireTableRowsUpdated(r, r);
            changed();
        }

        /** Publish the snapshot the handlers read and save it. */
        void changed() {
            rules = rows.stream().filter(r -> r.on() && r.problem() == null).toList();
            if (store != null) store.setString("rules", dumpRules(rows));
            hosts.changed(); // status line and banner mention the rule count
        }
    }

    private JComponent rulesPanel() {
        rulesTable.getColumnModel().getColumn(0).setMaxWidth(40);
        rulesTable.getColumnModel().getColumn(1).setMaxWidth(80);
        rulesTable.getColumnModel().getColumn(2).setMaxWidth(80);
        rulesTable.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) { if (e.getClickCount() == 2 && rulesTable.columnAtPoint(e.getPoint()) > 0) editRuleAt(rulesTable.getSelectedRow()); }
        });
        var b = new JPanel(new GridLayout(0, 1, 0, 3));
        b.add(button("Add", e -> {
            var r = editRule(new RRule(true, RAct.SET, RTgt.HEADER, "", "", ""));
            if (r != null) { rulesModel.rows.add(r); rulesModel.fireTableDataChanged(); rulesModel.changed(); }
        }));
        b.add(button("Edit", e -> editRuleAt(rulesTable.getSelectedRow())));
        b.add(button("Remove", e -> {
            int[] sel = rulesTable.getSelectedRows();
            for (int i = sel.length - 1; i >= 0; i--) rulesModel.rows.remove(sel[i]);
            rulesModel.fireTableDataChanged();
            rulesModel.changed();
        }));
        b.add(button("Up", e -> moveRule(-1)));
        b.add(button("Down", e -> moveRule(1)));
        b.add(button("Paste", e -> {
            try {
                var clip = Toolkit.getDefaultToolkit().getSystemClipboard();
                if (!clip.isDataFlavorAvailable(DataFlavor.stringFlavor)) return;
                int bad = 0;
                for (String line : ((String) clip.getData(DataFlavor.stringFlavor)).split("\\R")) {
                    if (line.isBlank() || line.trim().startsWith("#")) continue;
                    var r = parseRule(line);
                    if (r == null) bad++; else rulesModel.rows.add(r);
                }
                rulesModel.fireTableDataChanged();
                rulesModel.changed();
                if (bad > 0) setStatus(bad + " pasted line(s) were not rules (e.g. SET HEADER X-A = v)");
            } catch (Exception ex) {
                setStatus("paste failed: " + ex.getMessage());
            }
        }));
        var west = new JPanel(new BorderLayout());
        west.add(b, BorderLayout.NORTH);
        var help = new JLabel("<html>Run top to bottom on every request to a ticked host, after Follow &amp; set. "
                + "Values: ${uuid} ${rand:16} ${epoch} ${epochms} ${iso} ${counter} ${cookie:NAME} ${header:NAME} "
                + "${b64:X} ${unb64:X} ${url:X} ${unurl:X} ${sha256:X}, nestable. Replace uses a regex; $1 works.</html>");
        var p = new JPanel(new BorderLayout(8, 0));
        p.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        p.add(west, BorderLayout.WEST);
        p.add(new JScrollPane(rulesTable), BorderLayout.CENTER);
        p.add(help, BorderLayout.SOUTH);
        return p;
    }

    private void editRuleAt(int row) {
        if (row < 0 || row >= rulesModel.rows.size()) return;
        var r = editRule(rulesModel.rows.get(row));
        if (r == null) return;
        rulesModel.rows.set(row, r);
        rulesModel.fireTableRowsUpdated(row, row);
        rulesModel.changed();
    }

    private void moveRule(int d) {
        int i = rulesTable.getSelectedRow(), j = i + d;
        if (i < 0 || j < 0 || j >= rulesModel.rows.size()) return;
        Collections.swap(rulesModel.rows, i, j);
        rulesModel.fireTableDataChanged();
        rulesTable.setRowSelectionInterval(j, j);
        rulesModel.changed();
    }

    /** The add/edit dialog; it re-asks until the rule can work, so a broken rule never reaches the table. */
    private RRule editRule(RRule init) {
        var act = new JComboBox<>(RAct.values());
        var tgt = new JComboBox<>(RTgt.values());
        act.setSelectedItem(init.act());
        tgt.setSelectedItem(init.tgt());
        var name = new JTextField(init.name(), 28);
        var match = new JTextField(init.match(), 28);
        var value = new JTextField(init.value(), 28);
        var form = new JPanel(new GridLayout(0, 2, 6, 4));
        form.add(new JLabel("Action"));
        form.add(act);
        form.add(new JLabel("Target"));
        form.add(tgt);
        form.add(new JLabel("Name (header / cookie / parameter; not for Body)"));
        form.add(name);
        form.add(new JLabel("Match regex (Replace only)"));
        form.add(match);
        form.add(new JLabel("Value / replacement (templates ok; not for Remove)"));
        form.add(value);
        while (true) {
            if (JOptionPane.showConfirmDialog(rulesTable, form, "Rule", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                    != JOptionPane.OK_OPTION) return null;
            var r = new RRule(init.on(), (RAct) act.getSelectedItem(), (RTgt) tgt.getSelectedItem(), name.getText().trim(),
                    match.getText(), value.getText());
            String bad = r.problem();
            if (bad == null) return r;
            JOptionPane.showMessageDialog(rulesTable, bad, "This rule cannot work yet", JOptionPane.WARNING_MESSAGE);
        }
    }

    private void stopEditing() { if (hostTable.isEditing()) hostTable.getCellEditor().stopCellEditing(); }

    private void move(int d) {
        stopEditing();
        int i = hostTable.getSelectedRow(), j = i + d;
        if (i < 0 || j < 0 || j >= hosts.rows.size()) return;
        Collections.swap(hosts.rows, i, j);
        hosts.fireTableDataChanged();
        hostTable.setRowSelectionInterval(j, j);
        hosts.changed();
    }

    private static JButton button(String text, java.awt.event.ActionListener l) {
        var b = new JButton(text);
        b.addActionListener(l);
        return b;
    }

    // ---- config UI ---------------------------------------------------------------------------
    private JComponent buildUi() {
        var form = new JPanel();
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS)); // hidden rows (the warning) take no space
        form.add(row("Cookie names to follow (comma-sep, blank = all):", namesF));
        form.add(row("Headers to follow (comma-sep, e.g. Authorization, X-CSRF-Token):", hdrsF));
        var tools = new JPanel(new WrapFlow());
        tools.setAlignmentX(Component.LEFT_ALIGNMENT);
        tools.add(new JLabel("Learn from:"));
        tools.setToolTipText("Proxy = any proxied client (Burp browser, curl, ...); its requests are read too");
        for (ToolType t : TOOLS) {
            var b = new JCheckBox(t.toolName());
            if (RISKY.contains(t))
                b.setToolTipText("Responses from " + t.toolName() + " can replace the saved session cookie");
            b.addActionListener(e -> apply()); // takes effect (and the warning updates) immediately
            toolBoxes.put(t, b);
            tools.add(b);
        }
        form.add(tools);
        toolWarn.setAlignmentX(Component.LEFT_ALIGNMENT);
        toolWarn.setForeground(new Color(0xC2, 0x5E, 0x00));
        toolWarn.setBorder(BorderFactory.createEmptyBorder(0, 6, 4, 6));
        toolWarn.setVisible(false);
        form.add(toolWarn);
        allowHttpBox.setAlignmentX(Component.LEFT_ALIGNMENT);
        allowHttpBox.setToolTipText("<html><body style='width:340px'>Off by default. HeadMaster never injects the followed "
                + "session (captured cookies / Authorization / CSRF headers) onto a plaintext <b>http://</b> request, so the "
                + "token can't leak in the clear. <b>Ticking this also makes HeadMaster learn session values from plaintext "
                + "traffic</b>, which a network attacker can forge (session-fixation risk). Tick only if the target is "
                + "genuinely HTTP-only and you accept both.</body></html>");
        allowHttpBox.addActionListener(e -> apply());
        form.add(allowHttpBox);

        var statPane = new JPanel(new BorderLayout());
        var statLabel = new JLabel("Static headers, one per line: \"Name: value\" sets, \"-Name\" removes");
        statLabel.setToolTipText("e.g. X-Pentest: ENG-1234 (flags pentest traffic); -Server removes a header");
        statPane.add(statLabel, BorderLayout.NORTH);
        statPane.add(new JScrollPane(staticF), BorderLayout.CENTER);

        var applyB = new JButton("Apply & save"); applyB.addActionListener(e -> apply());
        var clearB = new JButton("Clear jar");
        clearB.addActionListener(e -> {
            sessions.jars.clear();
            // Unloading can cancel the pending redraw before it persists the clear.
            if (store != null) store.setString("jar", "");
            refresh();
        });
        var btnRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        btnRow.add(applyB);
        btnRow.add(clearB);
        sharing.addActionListener(e -> configureSharing());
        btnRow.add(sharing);
        status.setEditable(false);
        status.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 6));
        status.setOpaque(false);
        var buttons = new JPanel(new BorderLayout());
        buttons.add(btnRow, BorderLayout.WEST);
        buttons.add(status, BorderLayout.CENTER); // takes the rest of the row: its text never moves the buttons
        statusTimer.start();

        // left: what to follow / set; right: where (hosts in scope)
        var left = new JPanel(new BorderLayout(0, 4));
        left.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        left.add(form, BorderLayout.NORTH);
        left.add(statPane, BorderLayout.CENTER);
        var leftTabs = new JTabbedPane();
        leftTabs.addTab("Follow & set", left);
        leftTabs.addTab("Rules", rulesPanel());
        var hostsPane = hostPanel();
        // Explicit minimums: without them each side's own minimum (the form, the table) can add up to more than a
        // half-width window, which freezes the divider and pushes the Hosts panel out of view.
        leftTabs.setMinimumSize(new Dimension(300, 100));
        hostsPane.setMinimumSize(new Dimension(300, 100));
        var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftTabs, hostsPane);
        split.setResizeWeight(0.5);
        split.setContinuousLayout(true);
        split.setOneTouchExpandable(true);
        splitPane = split;
        split.setBorder(null);
        var top = new JPanel(new BorderLayout(0, 4));
        top.add(split, BorderLayout.CENTER);
        top.add(buttons, BorderLayout.SOUTH);

        var stepsPanel = new JPanel(new GridLayout(0, 1, 0, 2));
        stepsPanel.setBorder(BorderFactory.createTitledBorder("Next steps"));
        for (int i = 0; i < steps.length; i++) {
            steps[i] = new JLabel(" ");
            var line = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
            line.add(steps[i]);
            if (i == 2) line.add(ruleBtn); // step 3 carries the rule toggle inline
            stepsPanel.add(line);
            if (i == 2) { // ...and, right under it, the rule's Tools scope: the same boxes as in Burp's rule dialog
                var scopeRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
                scopeRow.add(new JLabel("       Rule applies to:"));
                for (String n : RULE_TOOLS) {
                    var b = new JCheckBox(n);
                    b.setToolTipText(n.equals("Proxy") ? "Burp: \"use with caution\". Needed to put static headers on browser traffic"
                            : "Tools scope of the HeadMaster rule in Settings > Sessions; edits here and there stay in sync");
                    b.addActionListener(e -> onScopeBox());
                    scopeBoxes.put(n, b);
                    scopeRow.add(b);
                }
                stepsPanel.add(scopeRow);
            }
        }
        ruleBtn.addActionListener(e -> onRuleButton());
        banner.setOpaque(true);
        banner.setFont(banner.getFont().deriveFont(Font.BOLD, 14f));
        banner.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));
        var lower = new JPanel(new BorderLayout(0, 6));
        lower.add(stepsPanel, BorderLayout.NORTH);
        lower.add(capturePanel(), BorderLayout.CENTER);
        var head = new JPanel(new BorderLayout(0, 8));
        head.add(banner, BorderLayout.NORTH);
        head.add(top, BorderLayout.CENTER);
        var root = new JPanel(new BorderLayout(0, 8));
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        root.add(head, BorderLayout.NORTH);
        root.add(lower, BorderLayout.CENTER);
        guide();
        ui = root;
        return root;
    }

    // ---- notification dot on our Burp tab ------------------------------------------------------
    // Burp has no API for it, so the dot goes on the tab of Burp's own main tab pane, only while another tab is showing,
    // and goes away when the HeadMaster tab is opened. Any failure here is logged once and never affects the extension.
    private static final Icon DOT = new Icon() {
        @Override public void paintIcon(Component c, Graphics g, int x, int y) {
            var g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(new Color(0xE5, 0x48, 0x2D));
            g2.fillOval(x, y, 8, 8);
            g2.dispose();
        }
        @Override public int getIconWidth() { return 10; }
        @Override public int getIconHeight() { return 8; }
    };
    private JPanel ui;
    private JSplitPane splitPane;
    private JTabbedPane tabs;
    private Component tabChild;
    private boolean dotFailed;

    private void attention(String why) { SwingUtilities.invokeLater(() -> setDot(true, why)); }

    private void setDot(boolean on, String why) {
        try {
            if (tabs == null) {
                var tp = (JTabbedPane) SwingUtilities.getAncestorOfClass(JTabbedPane.class, ui);
                if (tp == null) return;
                Component c = ui;
                while (c.getParent() != tp) c = c.getParent();
                tabs = tp;
                tabChild = c;
                tp.addChangeListener(e -> { if (tp.getSelectedComponent() == tabChild) setDot(false, null); }); // opened: clear
            }
            int i = tabs.indexOfComponent(tabChild);
            if (i < 0 || (on && tabs.getSelectedIndex() == i)) return; // already looking at it
            Icon icon = on ? DOT : null;
            if (tabs.getTabComponentAt(i) instanceof Container tc && findLabel(tc) instanceof JLabel l) l.setIcon(icon);
            else tabs.setIconAt(i, icon);
            tabs.setToolTipTextAt(i, on ? why : null);
        } catch (RuntimeException e) {
            if (!dotFailed) api.logging().logToError("tab dot failed: " + e);
            dotFailed = true;
        }
    }

    private static JLabel findLabel(Container c) {
        if (c instanceof JLabel l) return l;
        for (Component k : c.getComponents())
            if (k instanceof Container kc && findLabel(kc) instanceof JLabel l) return l;
        return null;
    }

    /** Label above its input, the input as wide as the pane: nothing wraps out of sight in a narrow window. */
    private static JPanel row(String label, JComponent c) {
        var p = new JPanel(new BorderLayout(0, 2));
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.setBorder(BorderFactory.createEmptyBorder(2, 5, 2, 5));
        p.add(new JLabel(label), BorderLayout.NORTH);
        p.add(c, BorderLayout.CENTER);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, p.getPreferredSize().height));
        return p;
    }

    /** FlowLayout that reports the height of its wrapped rows, so a narrow pane grows taller instead of clipping. */
    @SuppressWarnings("serial")
    private static final class WrapFlow extends FlowLayout {
        WrapFlow() { super(FlowLayout.LEFT); }

        @Override public Dimension preferredLayoutSize(Container t) { return size(t, true); }

        @Override public Dimension minimumLayoutSize(Container t) { return size(t, false); }

        private Dimension size(Container t, boolean preferred) {
            synchronized (t.getTreeLock()) {
                int max = (t.getWidth() > 0 ? t.getWidth() : Integer.MAX_VALUE) - t.getInsets().left - t.getInsets().right - 2 * getHgap();
                int x = 0, rowH = 0, h = 0, w = 0;
                for (Component c : t.getComponents()) {
                    if (!c.isVisible()) continue;
                    Dimension d = preferred ? c.getPreferredSize() : c.getMinimumSize();
                    if (x > 0 && x + d.width > max) { h += rowH + getVgap(); w = Math.max(w, x); x = 0; rowH = 0; }
                    x += d.width + getHgap();
                    rowH = Math.max(rowH, d.height);
                }
                h += rowH;
                w = Math.max(w, x);
                var in = t.getInsets();
                return new Dimension(preferred ? w + in.left + in.right + 2 * getHgap() : 0,
                        h + in.top + in.bottom + 2 * getVgap());
            }
        }
    }

    // Tools whose responses can silently swap the scan's session: manual tests / other accounts.
    private static final Set<ToolType> RISKY = EnumSet.of(ToolType.REPEATER, ToolType.INTRUDER, ToolType.EXTENSIONS);

    private List<ToolType> riskyTicked() {
        return toolBoxes.entrySet().stream().filter(e -> e.getValue().isSelected() && RISKY.contains(e.getKey()))
                .map(Map.Entry::getKey).toList();
    }

    private static String names(List<ToolType> ts) {
        return ts.stream().map(ToolType::toolName).collect(Collectors.joining(", "));
    }

    private void updateToolWarn() {
        var risky = riskyTicked();
        toolWarn.setVisible(!risky.isEmpty());
        toolWarn.setText("<html><body style='width:300px'>⚠ <b>" + names(risky) + "</b>: a response from "
                + (risky.size() > 1 ? "these" : "this") + " can replace the saved session cookie. Testing another account "
                + "in Repeater, for example, makes the crawl/audit continue as that account, with no other warning. "
                + "Safest: leave only Proxy and Scanner ticked, or untick the host while you test by hand.</body></html>");
    }

    private static Set<String> csv(String s) {
        return Arrays.stream(s.split(",")).map(String::trim).filter(x -> !x.isEmpty())
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    /** First call (from initialize) loads saved settings into the fields; later calls save them. */
    private void apply() {
        if (!loaded) {
            loaded = true;
            String policy = store.getString("sessionPolicy");
            if (policy == null) {
                policy = store.getString("hosts") != null || store.getString("host") != null
                        || store.getString("jar") != null || store.getString("tools") != null ? "legacy" : "isolated";
                store.setString("sessionPolicy", policy);
            }
            try { sessions = new Sessions(policy); }
            catch (IllegalArgumentException bad) {
                sessions = new Sessions("isolated");
                api.logging().logToError("Invalid session configuration. Using per-host isolation.");
            }
            sessions.restore(nz(store.getString("jar")));
            updateSharingLabel();
            loadHosts();
            rulesModel.rows.addAll(loadRules(nz(store.getString("rules"))));
            rules = rulesModel.rows.stream().filter(r -> r.on() && r.problem() == null).toList();
            hadCaptured = sessions.captured();
            namesF.setText(nz(store.getString("names")));
            hdrsF.setText(nz(store.getString("headers")));
            staticF.setText(nz(store.getString("static")));
            allowHttpBox.setSelected("1".equals(store.getString("allowHttp"))); // HM-01: default OFF
            var toolSel = selectedTools(store.getString("tools")); // RAW: a saved-empty ("none") selection differs from never-saved
            toolBoxes.forEach((t, b) -> b.setSelected(toolSel.tools().contains(t)));
        }
        stopEditing();
        names = Collections.unmodifiableSet(csv(namesF.getText()));
        pruneCookies(); // HM-02: the follow allowlist prunes captured cookies too, symmetric to the header prune below
        hdrs = csv(hdrsF.getText()).stream()
                .filter(s -> !s.equalsIgnoreCase("cookie") && !s.equalsIgnoreCase("set-cookie")) // cookies have own field
                .collect(Collectors.toUnmodifiableMap(String::toLowerCase, s -> s, (a, b) -> a));
        sessions.jars.values().forEach(j -> j.headers.keySet().removeIf(k -> !hdrs.containsKey(k)));
        statics = parseStatics(staticF.getText());
        staticBad = ignoredStatics(staticF.getText());
        allowHttpInject = allowHttpBox.isSelected();
        var sel = toolBoxes.entrySet().stream().filter(e -> e.getValue().isSelected()).map(Map.Entry::getKey).toList();
        learn = sel.isEmpty() ? Set.of() : EnumSet.copyOf(sel);
        store.setString("names", namesF.getText().trim());
        store.setString("headers", hdrsF.getText().trim());
        store.setString("static", staticF.getText());
        store.setString("allowHttp", allowHttpInject ? "1" : "0");
        // HM-08: an explicitly empty selection is saved as the sentinel "none", so a reload keeps it empty instead of
        // falling back to the PROXY+SCANNER first-run defaults (null/absent).
        store.setString("tools", sel.isEmpty() ? "none" : sel.stream().map(Enum::name).collect(Collectors.joining(",")));
        updateToolWarn();
        hosts.changed();
        refresh();
    }

    private boolean wanted(String n) { var s = names; return s.isEmpty() || s.contains(n); }

    /** Drop captured cookies the follow allowlist excludes (HM-02: injection honors `names`, like learning already does). */
    private void pruneCookies() {
        sessions.jars.values().forEach(j -> j.cookies.keySet().removeIf(k -> !wanted(k)));
    }

    /** Which "Learn from" tools a saved setting selects, and whether it fell back to first-run defaults (HM-08):
     *  null/absent/legacy-empty -> PROXY+SCANNER defaults; the sentinel "none" -> an explicit empty set; else the named
     *  tools. Pure, self-checked. */
    record ToolSel(Set<ToolType> tools, boolean defaulted) {}

    static ToolSel selectedTools(String saved) {
        if (saved == null || saved.isEmpty()) return new ToolSel(EnumSet.of(ToolType.PROXY, ToolType.SCANNER), true);
        if (saved.equals("none")) return new ToolSel(EnumSet.noneOf(ToolType.class), false);
        var names = Arrays.asList(saved.split(","));
        var set = EnumSet.noneOf(ToolType.class);
        for (ToolType t : TOOLS) if (names.contains(t.name())) set.add(t);
        return new ToolSel(set, false);
    }

    /** Coalesced: a busy scan can set the cookie many times a second, the table redraws at most every 150 ms. */
    private synchronized void refresh() {
        // Timer.start is idempotent while pending. Only the callback needs the EDT.
        if (!unloaded) rebuildTimer.start();
    }

    private synchronized void stopTimers() {
        unloaded = true;
        rebuildTimer.stop();
        statusTimer.stop();
    }

    /** Checklist + on/off banner. We only guide toward Crawl and audit; the user starts the scan. */
    private void guide() {
        if (steps[0] == null) return; // UI not built yet
        var hostRules = scope.stream().filter(r -> r.on() && r.p() != null).toList();
        boolean captured = sessions.captured();
        var r = rule;
        String s3 = switch (r.state()) {
            case ABSENT -> "not in Burp yet, click Add rule";
            case OFF -> "found, disabled";
            case ON -> "enabled for " + (r.tools().isEmpty() ? "?" : r.tools())
                    + (r.tools().contains("Scanner") ? "" : "  (tick Scanner below for Crawl and audit)")
                    + (statics.isEmpty() || r.tools().contains("Proxy") ? ""
                            : "  (static headers only reach the ticked tools: tick Proxy below to put them on browser traffic)");
        };
        steps[0].setText((hostRules.isEmpty() ? "[ ]" : "[x]") + " 1. Tick the target host(s) above (hosts appear as you browse through the proxy)");
        steps[1].setText(captured ? "[x] 2. Session captured: " + sessions.count(true) + " cookie(s), " + sessions.count(false) + " header(s), listed below"
                : "[ ] 2. Log in (incl. MFA) in the Burp browser; the cookie shows up in the list below");
        steps[2].setText((r.state() == RuleState.ON ? "[x]" : "[ ]")
                + " 3. Burp session rule (Invoke a Burp extension > HeadMaster, only action): " + s3);
        // HM-12: steps 4 and 5 are manual actions HeadMaster can't observe, so they are plain instructions (a "→" bullet),
        // not "[ ]" checkboxes that would look like trackable progress and never tick.
        steps[3].setText("→ 4. Add the target to Target scope; exclude logout/sign-out URLs.");
        steps[4].setText("→ 5. Dashboard > New scan > Crawl and audit: enter the start URL and start it. "
                + "While it runs, the cookie value below should keep changing.");
        ruleBtn.setText(switch (r.state()) { case ABSENT -> "Add rule"; case OFF -> "Enable"; case ON -> "Disable"; });
        ruleBtn.setEnabled(!ruleBusy);
        var have = List.of(r.tools().split(", "));
        scopeBoxes.forEach((n, b) -> {
            b.setEnabled(r.state() == RuleState.ON && !ruleBusy); // greyed unless the rule is enabled
            if (!ruleBusy) b.setSelected(have.contains(n));        // Burp's rule is the truth; never fight a write in flight
            String why = RULE_RISK.get(n);
            if (why != null) { // yellow while ticked, explained on hover (also while unticked, so it is known before ticking)
                b.setOpaque(b.isSelected());
                b.setBackground(b.isSelected() ? WARN_YELLOW : null);
                b.setForeground(b.isSelected() ? Color.BLACK : null);
                b.setToolTipText("<html><body style='width:340px'><b>" + (b.isSelected() ? "Caution: " : "Before ticking: ") + n
                        + "</b><br>" + why + "</body></html>");
            }
        });

        String hostsTxt = hostRules.stream().map(x -> x.p().pattern().replace("\\.", ".")).collect(Collectors.joining(", "));
        String what = "following cookies [" + (names.isEmpty() ? "all" : String.join(", ", names)) + "]"
                + (hdrs.isEmpty() ? "" : ", headers [" + String.join(", ", hdrs.values()) + "]")
                + (rules.isEmpty() ? "" : ", " + rules.size() + " rule(s)")
                + (statics.isEmpty() ? "" : ", setting " + statics.stream().map(x -> (x[1] == null ? "-" : "") + x[0])
                        .collect(Collectors.joining(", ")));
        if (pollFailed) { // HM-06(d): until a poll succeeds we genuinely don't know the rule's state; don't claim OFF/LIVE
            banner.setText("◌ Rule status unknown: could not read Burp's session rules (retrying every 2s)");
            banner.setBackground(new Color(0xDD, 0xDD, 0xDD));
            banner.setForeground(new Color(0x33, 0x33, 0x33));
        } else if (r.state() == RuleState.ON && !hostRules.isEmpty()) {
            // HM-06(c): "LIVE" only once a request was actually modified; configured-but-no-traffic-yet is "Armed".
            boolean live = changed.get() > 0;
            banner.setText((live ? "● LIVE: modifying " : "◐ Armed (configured, waiting for traffic): will modify ")
                    + (r.tools().isEmpty() ? "?" : r.tools()) + " requests to " + abbr(hostsTxt, 70) + " - " + abbr(what, 110)
                    + (riskyTicked().isEmpty() ? "" : "   ⚠ also learning from " + names(riskyTicked())));
            banner.setBackground(live ? new Color(0xD9, 0x73, 0x0D) : new Color(0xB0, 0x8A, 0x2E));
            banner.setForeground(Color.WHITE);
        } else {
            banner.setText(r.state() == RuleState.ON ? "● Rule enabled, but no host is ticked: requests are not modified"
                    : "○ OFF: " + (r.state() == RuleState.OFF ? "the HeadMaster rule is disabled"
                            : "no HeadMaster rule in Burp's session handling rules") + "; requests are not modified");
            banner.setBackground(new Color(0xDD, 0xDD, 0xDD));
            banner.setForeground(new Color(0x33, 0x33, 0x33));
        }
        if (r.state() == RuleState.ABSENT && !ruleBusy) {
            ruleBtn.setFont(ruleBtn.getFont().deriveFont(Font.BOLD, 14f));
            ruleBtn.setForeground(new Color(0x352700));
            paintMissingRule();
        } else {
            ruleBtn.setFont(UIManager.getFont("Button.font"));
            ruleBtn.setForeground(UIManager.getColor("Button.foreground"));
            ruleBtn.setBackground(UIManager.getColor("Button.background"));
        }
    }

    private void paintMissingRule() {
        banner.setBackground(new Color(pulseBright ? 0xFFEB97 : 0xFFF4C5));
        ruleBtn.setBackground(new Color(pulseBright ? 0xFFCD36 : 0xFFDE69));
    }

    private void setStatus(String base) {
        statusBase = base;
        renderStatus();
    }

    /** Settings part + live counters in the one field. Skipped while it is unchanged or the user is selecting in it. */
    private void renderStatus() {
        String text = statusBase + " | " + activityText(calls.get(), hostMatched.get(), changed.get(), unchanged.get(), lastApplied)
                + (failed.get() > 0 ? " | FAILED " + failed.get() + "x: " + lastError : "");
        if (text.equals(status.getText()) || status.getSelectedText() != null) return;
        status.setText(text);
        status.setCaretPosition(0);
    }

    /** Proof the rule runs, without overstating it (HM-06): how often Burp called it, how often on a ticked host, and
     *  how many requests it ACTUALLY modified (not merely "applied to"). */
    static String activityText(long calls, long hostMatched, long changed, long unchanged, String last) {
        if (calls == 0) return "rule not called yet (Burp has not run it on any request)";
        if (hostMatched == 0) return "rule called " + calls + "x (no request was for a ticked host)";
        return "rule called " + calls + "x, matched " + hostMatched + " on ticked host(s), modified " + changed
                + ", unchanged " + unchanged + (changed > 0 ? ", last " + last : "");
    }

    private static String abbr(String s, int n) { return s.length() <= n ? s : s.substring(0, n - 1) + "…"; }

    // ---- Burp session-handling rule: live status + enable/disable ----------------------------
    // The rule is found by name in Burp's own settings (so it follows whatever the user sees in Settings > Sessions);
    // enabling/disabling flips only that rule's "enabled" flag and re-imports the same rules list.
    private static final String RULES_PATH = "project_options.sessions.session_handling_rules";

    /** The Tools-scope names in Burp's rule dialog, in its order. "Proxy" and "Extensions" are confirmed against a real export; every write is read back and checked. */
    static final List<String> RULE_TOOLS = List.of("Target", "Scanner", "Intruder", "Repeater", "Sequencer", "Burp AI", "Extensions", "Proxy");

    /** Tools whose requests carry a cookie someone chose on purpose, which HeadMaster would replace with the captured one. */
    static final Map<String, String> RULE_RISK = Map.of(
            "Extensions", "Autorize and other extensions send their own requests as 'Extensions', often with a different "
                    + "user's cookie on purpose (a low-privilege account, no account). HeadMaster would replace it with your "
                    + "captured session, so access-control tests look authorized. Untick before running them.",
            "Intruder", "A cookie you set by hand for another account is replaced with your captured session on ticked "
                    + "hosts, so you would be testing as the wrong user. Untick for other-account testing.",
            "Repeater", "A cookie you set by hand for another account is replaced with your captured session on ticked "
                    + "hosts, so you would be testing as the wrong user. Untick for other-account testing.");
    private static final Color WARN_YELLOW = new Color(0xFF, 0xE0, 0x66);

    enum RuleState { ABSENT, OFF, ON }

    record RuleInfo(RuleState state, String tools) {}

    private void startRulePoller() {
        poller = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
            var t = new Thread(r, "HeadMaster-rule-poll");
            t.setDaemon(true);
            return t;
        });
        poller.scheduleWithFixedDelay(this::pollRule, 0, 2, java.util.concurrent.TimeUnit.SECONDS);
    }

    private void pollRule() {
        if (ruleBusy) return;
        try {
            var info = analyze(api.burpSuite().exportProjectOptionsAsJson(RULES_PATH));
            boolean wasFailed = pollFailed;
            pollFailed = false;
            if (wasFailed || !info.equals(rule)) { // HM-06(d): recovered from an outage, or the state moved: repaint the banner
                boolean stateChanged = polled && info.state() != rule.state(); // not the first read after loading
                rule = info;
                SwingUtilities.invokeLater(this::guide);
                if (stateChanged) attention("rule is now " + info.state());
            }
            polled = true;
        } catch (Exception e) {
            if (!pollFailed) { // first failure: log once and show "Rule status unknown" now, not whenever traffic next repaints
                api.logging().logToError("rule poll failed: " + e);
                SwingUtilities.invokeLater(this::guide);
            }
            pollFailed = true;
        }
    }

    private void onRuleButton() {
        boolean target = rule.state() != RuleState.ON; // ABSENT: create it, enabled
        changeRule(before -> analyze(before).state() == RuleState.ABSENT ? withRule(before) : withEnabled(before, target),
                info -> (info.state() == RuleState.ON) == target);
    }

    /** A tick or untick of one of the Tools-scope boxes: write exactly the ticked set into the HeadMaster rule. */
    private void onScopeBox() {
        var want = scopeBoxes.entrySet().stream().filter(e -> e.getValue().isSelected()).map(Map.Entry::getKey)
                .collect(Collectors.toCollection(LinkedHashSet::new));
        changeRule(before -> withTools(before, want), info -> knownTools(info).equals(want));
    }

    private static Set<String> knownTools(RuleInfo i) {
        var s = new LinkedHashSet<>(List.of(i.tools().split(", ")));
        s.retainAll(RULE_TOOLS);
        return s;
    }

    /**
     * Edit Burp's session rules list, import it, read it back and VERIFY it. HM-05: every rule that isn't ours must be
     * byte-identical before and after the import; if any unrelated rule was added, dropped or changed, the previous list
     * is restored. HM-04: an edit is declined (never imported) when Burp holds more than one exact HeadMaster rule, since
     * we can't tell which to touch. Controls are greyed while this runs.
     */
    private void changeRule(UnaryOperator<String> edit, Predicate<RuleInfo> applied) {
        ruleBusy = true;
        guide();
        var t = new Thread(() -> {
            String err = null;
            try {
                String before = api.burpSuite().exportProjectOptionsAsJson(RULES_PATH);
                if (headMasterRuleCount(Json.parse(before)) > 1) { // HM-04: 0-or-multiple ambiguity (create path has 0 and is fine)
                    rule = analyze(before);
                    err = "0 or multiple exact HeadMaster rules; declined — remove duplicates in Settings > Sessions";
                } else {
                    String edited = edit.apply(before);
                    api.burpSuite().importProjectOptionsFromJson(edited);
                    String after = api.burpSuite().exportProjectOptionsAsJson(RULES_PATH);
                    rule = analyze(after); // trust Burp's state, not ours
                    if (!unrelatedRulesUnchanged(before, after)) {
                        api.burpSuite().importProjectOptionsFromJson(before);
                        rule = analyze(before);
                        err = "Burp changed other session rules; restored the previous list";
                    } else if (!applied.test(rule)) {
                        err = "Burp did not apply the change";
                    }
                }
            } catch (Exception ex) {
                err = ex.toString();
            }
            String msg = err;
            SwingUtilities.invokeLater(() -> {
                ruleBusy = false;
                guide();
                if (msg != null) { setStatus("rule: " + msg); attention("rule: " + msg); }
            });
        }, "HeadMaster-rule");
        t.setDaemon(true);
        t.start();
    }

    @SuppressWarnings("unchecked")
    private static List<Object> rulesOf(Object root) {
        Object o = root;
        for (String k : new String[]{"project_options", "sessions", "session_handling_rules", "rules"}) {
            if (!(o instanceof Map<?, ?> m)) return List.of();
            o = m.get(k);
        }
        return o instanceof List<?> l ? (List<Object>) l : List.of();
    }

    /**
     * HM-04: a rule is HeadMaster's iff its `actions` list holds an action with type == "invoke_extension" AND
     * action_name == "HeadMaster" — an EXACT match, not a substring of the rule's JSON (which would also match a rule
     * that merely mentions "HeadMaster" in its description, or a different extension's action). Pure, self-checked.
     */
    @SuppressWarnings("unchecked")
    static boolean isHeadMasterRule(Map<String, Object> rule) {
        if (!(rule.get("actions") instanceof List<?> actions)) return false;
        for (Object a : actions)
            if (a instanceof Map<?, ?> m && "invoke_extension".equals(m.get("type")) && "HeadMaster".equals(m.get("action_name")))
                return true;
        return false;
    }

    /** True unless the HeadMaster action itself is disabled (HM-04(c): a disabled action means the extension won't run). */
    private static boolean headMasterActionEnabled(Map<String, Object> rule) {
        if (!(rule.get("actions") instanceof List<?> actions)) return false;
        for (Object a : actions)
            if (a instanceof Map<?, ?> m && "invoke_extension".equals(m.get("type")) && "HeadMaster".equals(m.get("action_name")))
                return !Boolean.FALSE.equals(m.get("enabled"));
        return false;
    }

    @SuppressWarnings("unchecked")
    private static long headMasterRuleCount(Object root) {
        return rulesOf(root).stream().filter(o -> o instanceof Map && isHeadMasterRule((Map<String, Object>) o)).count();
    }

    /** State of the exact HeadMaster rule(s) in Burp's exported session-handling rules. Pure, self-checked. */
    @SuppressWarnings("unchecked")
    static RuleInfo analyze(String exported) {
        var state = RuleState.ABSENT;
        var tools = new LinkedHashSet<String>();
        for (Object o : rulesOf(Json.parse(exported))) {
            if (!(o instanceof Map)) continue;
            var r = (Map<String, Object>) o;
            if (!isHeadMasterRule(r)) continue;
            if (r.get("tools_scope") instanceof List<?> l) l.forEach(t -> tools.add(String.valueOf(t))); // shown even if disabled
            if (Boolean.TRUE.equals(r.get("enabled")) && headMasterActionEnabled(r)) state = RuleState.ON;
            else if (state == RuleState.ABSENT) state = RuleState.OFF;
        }
        return new RuleInfo(state, String.join(", ", tools));
    }

    /** The same exported rules with the one exact HeadMaster rule's "enabled" flag set. HM-04: declines (returns the
     *  input unchanged) when there is not exactly one, so an ambiguous edit is never written. Pure, self-checked. */
    @SuppressWarnings("unchecked")
    static String withEnabled(String exported, boolean on) {
        Object root = Json.parse(exported);
        if (headMasterRuleCount(root) != 1) return exported;
        for (Object o : rulesOf(root)) {
            var r = (Map<String, Object>) o;
            if (isHeadMasterRule(r)) r.put("enabled", on);
        }
        return Json.write(root);
    }

    /** The same exported rules with the one exact HeadMaster rule's Tools scope set to `tools` (names Burp doesn't list
     *  here are kept). HM-04: declines (input unchanged) unless exactly one exact HeadMaster rule exists. Pure, self-checked. */
    @SuppressWarnings("unchecked")
    static String withTools(String exported, Set<String> tools) {
        Object root = Json.parse(exported);
        if (headMasterRuleCount(root) != 1) return exported;
        for (Object o : rulesOf(root)) {
            var r = (Map<String, Object>) o;
            if (!isHeadMasterRule(r)) continue;
            var scope = new ArrayList<Object>();
            if (r.get("tools_scope") instanceof List<?> l) l.stream().filter(t -> !RULE_TOOLS.contains(t)).forEach(scope::add);
            RULE_TOOLS.stream().filter(tools::contains).forEach(scope::add);
            r.put("tools_scope", scope);
        }
        return Json.write(root);
    }

    /** HM-05: every session-handling rule that is NOT ours, serialized in order — the set the import must leave untouched. */
    @SuppressWarnings("unchecked")
    private static List<String> unrelatedRules(String exported) {
        var out = new ArrayList<String>();
        for (Object o : rulesOf(Json.parse(exported)))
            if (o instanceof Map<?, ?> m && !isHeadMasterRule((Map<String, Object>) m)) out.add(Json.write(m));
        return out;
    }

    /** HM-05: are all the UNRELATED rules byte-identical across two exports? (A real content check, not just list length.) */
    static boolean unrelatedRulesUnchanged(String before, String after) {
        return unrelatedRules(before).equals(unrelatedRules(after));
    }

    /**
     * The same exported rules with a HeadMaster rule appended (last, as it must run after the others): its only action is
     * "Invoke a Burp extension > HeadMaster", for the Scanner. The shape is copied from a rule made in Burp's own UI.
     */
    @SuppressWarnings("unchecked")
    static String withRule(String exported) {
        var action = new LinkedHashMap<String, Object>();
        action.put("action_name", "HeadMaster");
        action.put("enabled", true);
        action.put("type", "invoke_extension");
        var r = new LinkedHashMap<String, Object>();
        r.put("actions", new ArrayList<Object>(List.of(action)));
        r.put("description", "HeadMaster: follow rotating cookies/headers, set fixed headers");
        r.put("enabled", true);
        r.put("exclude_from_scope", new ArrayList<Object>());
        r.put("include_in_scope", new ArrayList<Object>());
        r.put("named_params", new ArrayList<Object>());
        r.put("restrict_scope_to_named_params", false);
        r.put("tools_scope", new ArrayList<Object>(List.of("Scanner")));
        r.put("url_scope", "all"); // HeadMaster itself only touches the ticked hosts
        r.put("url_scope_advanced_mode", false);
        Object root = Json.parse(exported); // always the full project_options.sessions.session_handling_rules nest
        Object o = root;
        for (String k : new String[]{"project_options", "sessions", "session_handling_rules"})
            o = ((Map<String, Object>) o).get(k);
        var sh = (Map<String, Object>) o;
        if (sh.get("rules") instanceof List<?> l) ((List<Object>) l).add(r);
        else sh.put("rules", new ArrayList<Object>(List.of(r)));
        return Json.write(root);
    }

    /** Minimal lossless JSON: objects -> LinkedHashMap (key order kept), arrays -> ArrayList, numbers kept as raw text. */
    static final class Json {
        record Num(String raw) {}

        private final String s;
        private int i;

        private Json(String s) { this.s = s; }

        static Object parse(String s) {
            var j = new Json(s);
            Object v = j.value();
            j.ws();
            if (j.i != s.length()) throw new IllegalArgumentException("trailing JSON at " + j.i);
            return v;
        }

        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        private char peek() { ws(); return s.charAt(i); }
        private void expect(char c) {
            if (peek() != c) throw new IllegalArgumentException("expected '" + c + "' at " + i);
            i++;
        }
        private boolean comma() { if (peek() == ',') { i++; return true; } return false; }

        private Object value() {
            char c = peek();
            if (c == '{') {
                i++;
                var m = new LinkedHashMap<String, Object>();
                if (peek() == '}') { i++; return m; }
                do { String k = str(); expect(':'); m.put(k, value()); } while (comma());
                expect('}');
                return m;
            }
            if (c == '[') {
                i++;
                var l = new ArrayList<Object>();
                if (peek() == ']') { i++; return l; }
                do { l.add(value()); } while (comma());
                expect(']');
                return l;
            }
            if (c == '"') return str();
            if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int st = i;
            while (i < s.length() && "+-.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
            if (st == i) throw new IllegalArgumentException("bad JSON at " + i);
            return new Num(s.substring(st, i));
        }

        private String str() {
            expect('"');
            var b = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = s.charAt(i++);
                switch (e) {
                    case 'n' -> b.append('\n');
                    case 't' -> b.append('\t');
                    case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'u' -> { b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; }
                    default -> b.append(e); // \" \\ \/
                }
            }
        }

        static String write(Object o) {
            var b = new StringBuilder();
            w(o, b);
            return b.toString();
        }

        /** Indented, for display only (never re-imported). */
        static String pretty(Object o) {
            var b = new StringBuilder();
            p(o, b, 0);
            return b.toString();
        }

        private static void p(Object o, StringBuilder b, int d) {
            String in = "  ".repeat(d + 1), out = "  ".repeat(d);
            if (o instanceof Map<?, ?> m && !m.isEmpty()) {
                b.append("{\n");
                boolean first = true;
                for (var e : m.entrySet()) {
                    if (!first) b.append(",\n");
                    first = false;
                    b.append(in);
                    q(String.valueOf(e.getKey()), b);
                    b.append(": ");
                    p(e.getValue(), b, d + 1);
                }
                b.append('\n').append(out).append('}');
            } else if (o instanceof List<?> l && !l.isEmpty()) {
                b.append("[\n");
                for (int k = 0; k < l.size(); k++) {
                    if (k > 0) b.append(",\n");
                    b.append(in);
                    p(l.get(k), b, d + 1);
                }
                b.append('\n').append(out).append(']');
            } else {
                w(o, b);
            }
        }

        private static void w(Object o, StringBuilder b) {
            if (o instanceof Map<?, ?> m) {
                b.append('{');
                boolean first = true;
                for (var e : m.entrySet()) {
                    if (!first) b.append(',');
                    first = false;
                    q(String.valueOf(e.getKey()), b);
                    b.append(':');
                    w(e.getValue(), b);
                }
                b.append('}');
            } else if (o instanceof List<?> l) {
                b.append('[');
                for (int k = 0; k < l.size(); k++) { if (k > 0) b.append(','); w(l.get(k), b); }
                b.append(']');
            } else if (o instanceof String t) {
                q(t, b);
            } else if (o instanceof Num n) {
                b.append(n.raw());
            } else {
                b.append(o); // Boolean, or "null"
            }
        }

        private static void q(String t, StringBuilder b) {
            b.append('"');
            for (char c : t.toCharArray()) {
                switch (c) {
                    case '"' -> b.append("\\\"");
                    case '\\' -> b.append("\\\\");
                    case '\n' -> b.append("\\n");
                    case '\r' -> b.append("\\r");
                    case '\t' -> b.append("\\t");
                    default -> { if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
                }
            }
            b.append('"');
        }
    }

    // ---- captured values table ---------------------------------------------------------------
    private record Cap(String kind, String key, String name, String host, long at, String value, boolean frozen) {}

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    @SuppressWarnings("serial")
    private final class CapModel extends AbstractTableModel {
        private final String[] cols = {"Type", "Name", "Host", "Updated", "Value"};
        List<Cap> rows = new ArrayList<>(); // EDT only

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public boolean isCellEditable(int r, int c) { return c == 4; } // double-click: selectable view of the value

        @Override public Object getValueAt(int r, int c) {
            Cap x = rows.get(r);
            return switch (c) {
                case 0 -> x.kind() + (x.frozen() ? " (frozen)" : "");
                case 1 -> x.name();
                case 2 -> x.host();
                case 3 -> TIME.format(Instant.ofEpochMilli(x.at()));
                default -> x.value();
            };
        }
    }

    /** Soft-wrapped monospace text. Wrapping is only visual: the text has no inserted newlines, so copying is exact. */
    private static JTextArea wrapArea() {
        var t = new JTextArea();
        t.setLineWrap(true);
        t.setWrapStyleWord(false); // values have no spaces: break anywhere
        t.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        t.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        return t;
    }

    /** Double-click a Value cell: a read-only, wrapped, fully selectable text area with everything pre-selected. */
    @SuppressWarnings("serial")
    private static final class ValueEditor extends AbstractCellEditor implements TableCellEditor {
        private final JTextArea ta = wrapArea();
        private final java.util.function.BooleanSupplier reveal; // HM-12: mask the value in the editor too, unless Reveal is on

        ValueEditor(java.util.function.BooleanSupplier reveal) { this.reveal = reveal; ta.setEditable(false); }

        @Override public Component getTableCellEditorComponent(JTable t, Object v, boolean sel, int r, int c) {
            ta.setText(reveal.getAsBoolean() ? String.valueOf(v) : mask(String.valueOf(v)));
            ta.setBackground(t.getBackground());
            ta.setForeground(t.getForeground());
            SwingUtilities.invokeLater(() -> { ta.requestFocusInWindow(); ta.selectAll(); });
            return ta;
        }

        @Override public Object getCellEditorValue() { return ta.getText(); }

        @Override public boolean isCellEditable(EventObject e) { // a single click must still just select the row
            return !(e instanceof MouseEvent m) || m.getClickCount() >= 2;
        }
    }

    /** HM-12: masked form of a captured value for the table — hides the secret, keeps its length visible. Pure, self-checked. */
    static String mask(String v) { return v.isEmpty() ? "" : "•••••• (" + v.length() + " chars)"; }

    private static Color stripe(JTable t, int row) {
        Color b = t.getBackground();
        if (row % 2 == 0) return b;
        int d = b.getRed() + b.getGreen() + b.getBlue() > 384 ? -12 : 12;
        return new Color(Math.max(0, Math.min(255, b.getRed() + d)), Math.max(0, Math.min(255, b.getGreen() + d)),
                Math.max(0, Math.min(255, b.getBlue() + d)));
    }

    @SuppressWarnings("serial")
    private JComponent capturePanel() {
        rebuildTimer.setRepeats(false);
        capTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        capTable.setShowGrid(true);
        capTable.setGridColor(Color.GRAY);
        capTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN); // Value takes the rest: wraps, never scrolls sideways
        capTable.setFillsViewportHeight(true);
        capTable.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);
        int[] widths = {60, 150, 190, 70, 400};
        for (int i = 0; i < widths.length; i++) capTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        capTable.getColumnModel().getColumn(0).setMaxWidth(110);
        capTable.getColumnModel().getColumn(1).setMinWidth(120); // Name and Host must not be squeezed by the wide Value
        capTable.getColumnModel().getColumn(2).setMinWidth(170);
        capTable.getColumnModel().getColumn(3).setMinWidth(70);
        capTable.getColumnModel().getColumn(3).setMaxWidth(90);

        capTable.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() { // spreadsheet look: top-aligned, zebra
            @Override public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean foc, int r, int c) {
                super.getTableCellRendererComponent(t, v, sel, foc, r, c);
                setVerticalAlignment(SwingConstants.TOP);
                if (!sel) setBackground(stripe(t, r));
                return this;
            }
        });
        var rend = wrapArea();
        rend.setOpaque(true);
        capTable.getColumnModel().getColumn(4).setCellRenderer((t, v, sel, foc, r, c) -> {
            rend.setText(revealValues ? String.valueOf(v) : mask(String.valueOf(v))); // HM-12: masked unless Reveal is on
            rend.setBackground(sel ? t.getSelectionBackground() : stripe(t, r));
            rend.setForeground(sel ? t.getSelectionForeground() : t.getForeground());
            return rend;
        });
        capTable.getColumnModel().getColumn(4).setCellEditor(new ValueEditor(() -> revealValues));
        capTable.addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override public void componentResized(java.awt.event.ComponentEvent e) { fitRows(); }
        });
        capTable.getTableHeader().addMouseListener(new java.awt.event.MouseAdapter() { // column dragged
            @Override public void mouseReleased(MouseEvent e) { fitRows(); }
        });

        capBtns[0] = button("Copy", e -> copySelected());
        capBtns[1] = button("Send to Decoder", e -> sendToDecoder());
        capBtns[2] = button("Freeze", e -> toggleFreeze());
        capBtns[2].setToolTipText("Keep this exact value: the app's later Set-Cookie / headers no longer replace it");
        capBtns[3] = button("Remove", e -> removeSelected());
        // HM-07(b): accurate about when a removed value comes back — a response OR a proxied request can re-learn it.
        capBtns[3].setToolTipText("<html><body style='width:320px'>Delete from HeadMaster's saved session. It returns if the "
                + "app sets it in a response, or a proxied request carries it, while \"Learn from\" is on, capture isn't "
                + "paused, and the host is in scope.</body></html>");
        capBtns[4] = button("Select all", e -> capTable.selectAll());

        // HM-03: stop learning new values without clearing the session (e.g. while you log in elsewhere or test another account).
        pauseBtn.setToolTipText("<html><body style='width:320px'>Stop learning new cookie/header values. The captured session "
                + "is kept and still injected; host discovery still runs. Use while logging in elsewhere or testing another "
                + "account, so that traffic can't overwrite the good session.</body></html>");
        pauseBtn.addActionListener(e -> {
            capturePaused = pauseBtn.isSelected();
            pauseBtn.setText(capturePaused ? "Resume capture" : "Pause capture");
            setStatus(capturePaused ? "capture paused: not learning new values" : "capture resumed");
        });
        // HM-12: captured values are masked by default; Reveal shows the real text. Copy/Send-to-Decoder always use the real value.
        revealBtn.setToolTipText("<html><body style='width:320px'>Show the real captured values in the table. They are masked "
                + "by default so a shoulder-surfer or a screen-share can't read a live session token. Copy and Send to "
                + "Decoder always operate on the real value.</body></html>");
        revealBtn.addActionListener(e -> {
            revealValues = revealBtn.isSelected();
            revealBtn.setText(revealValues ? "Hide values" : "Reveal values");
            if (capTable.isEditing()) capTable.getCellEditor().cancelCellEditing(); // HM-12: don't keep a revealed editor open
            fitRows();
            capTable.repaint();
            onCapSelection(); // HM-12: re-render the decoded pane for the current selection under the new reveal state
        });

        var popup = new JPopupMenu();
        for (var spec : List.<Map.Entry<String, Runnable>>of(
                Map.entry("Copy value", this::copySelected), Map.entry("Send to Decoder", this::sendToDecoder),
                Map.entry("Freeze / unfreeze", this::toggleFreeze), Map.entry("Remove", this::removeSelected))) {
            var item = new JMenuItem(spec.getKey());
            item.addActionListener(e -> spec.getValue().run());
            popup.add(item);
        }
        capTable.addMouseListener(new java.awt.event.MouseAdapter() {
            private void maybe(MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int r = capTable.rowAtPoint(e.getPoint());
                if (r >= 0 && !capTable.isRowSelected(r)) capTable.setRowSelectionInterval(r, r);
                popup.show(capTable, e.getX(), e.getY());
            }
            @Override public void mousePressed(MouseEvent e) { maybe(e); }
            @Override public void mouseReleased(MouseEvent e) { maybe(e); }
        });
        capTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke("DELETE"), "hm-remove");
        capTable.getActionMap().put("hm-remove", new AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { removeSelected(); }
        });
        capTable.getActionMap().put("copy", new AbstractAction() { // Ctrl+C: the value itself, not a spreadsheet dump
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { copySelected(); }
        });
        capTable.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) onCapSelection(); });

        var btns = new JPanel(new GridLayout(0, 1, 0, 3));
        for (var b : capBtns) btns.add(b);
        btns.add(revealBtn); // HM-12
        btns.add(pauseBtn);  // HM-03
        var west = new JPanel(new BorderLayout());
        west.add(btns, BorderLayout.NORTH);
        var scroll = new JScrollPane(capTable, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setPreferredSize(new Dimension(600, 150));
        var cap = new JPanel(new BorderLayout(8, 0));
        cap.setBorder(BorderFactory.createTitledBorder(
                "Captured values (live; double-click a Value to select it, Delete removes the selected rows)"));
        cap.add(west, BorderLayout.WEST);
        cap.add(scroll, BorderLayout.CENTER);

        decoded.setEditable(false);
        decoded.setLineWrap(true);
        decoded.setWrapStyleWord(false);
        decoded.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        var dec = new JScrollPane(decoded, ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        dec.setBorder(BorderFactory.createTitledBorder("Decoded (selected value: JWT, signed cookie, base64, URL-encoded)"));

        var vsplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, cap, dec);
        vsplit.setResizeWeight(0.65);
        vsplit.setBorder(null);
        onCapSelection();
        return vsplit;
    }

    /** Wrapped rows need per-row heights; recompute whenever rows or the Value column width change. */
    private void fitRows() {
        int w = capTable.getColumnModel().getColumn(4).getWidth();
        if (w <= 0) return;
        var probe = wrapArea();
        for (int r = 0; r < caps.rows.size(); r++) {
            probe.setText(revealValues ? caps.rows.get(r).value() : mask(caps.rows.get(r).value())); // HM-12: size to what's shown
            probe.setSize(w, Short.MAX_VALUE);
            capTable.setRowHeight(r, Math.max(capTable.getRowHeight(), probe.getPreferredSize().height));
        }
    }

    private void rebuild() {
        if (capTable.isEditing()) { refresh(); return; } // don't pull a value out from under a selection
        var keep = selectedCaps().stream().map(this::selectionKey).collect(Collectors.toSet());
        var rows = new ArrayList<Cap>();
        for (Session session : new TreeMap<>(sessions.jars).values()) {
            new TreeMap<>(session.cookies).forEach((k, v) ->
                    rows.add(new Cap("cookie", k, k, v.host(), v.at(), v.value(), v.frozen())));
            new TreeMap<>(session.headers).forEach((k, v) ->
                    rows.add(new Cap("header", k, hdrs.getOrDefault(k, k), v.host(), v.at(), v.value(), v.frozen())));
        }
        caps.rows = rows;
        if (store != null) store.setString("jar", sessions.dump());
        boolean captured = sessions.captured();
        if (captured && !hadCaptured) attention("session captured");
        hadCaptured = captured;
        caps.fireTableDataChanged();
        for (int i = 0; i < rows.size(); i++)
            if (keep.contains(selectionKey(rows.get(i)))) capTable.addRowSelectionInterval(i, i);
        fitRows();
        onCapSelection();
        guide();
    }

    private List<String> selectionKey(Cap c) {
        return List.of(sessions.key(c.host()), c.kind(), c.key());
    }

    private Map<String, Val> capturedMap(Cap c) {
        Session session = sessions.forHost(c.host());
        return c.kind().equals("cookie") ? session.cookies : session.headers;
    }

    private List<Cap> selectedCaps() {
        var out = new ArrayList<Cap>();
        for (int r : capTable.getSelectedRows()) if (r < caps.rows.size()) out.add(caps.rows.get(r));
        return out;
    }

    private void onCapSelection() {
        var sel = selectedCaps();
        for (int i : new int[]{0, 1, 2, 3}) capBtns[i].setEnabled(!sel.isEmpty());
        capBtns[2].setText(!sel.isEmpty() && sel.stream().allMatch(Cap::frozen) ? "Unfreeze" : "Freeze");
        // HM-12: the decoded pane shows the raw/decoded secret, so gate it on Reveal like the table and editor.
        String d = sel.size() == 1 && revealValues ? decode(sel.get(0).value()) : null;
        decoded.setText(sel.size() != 1
                ? (sel.isEmpty() ? "(select a value to see it decoded)" : "(select a single value to see it decoded)")
                : !revealValues ? "(enable \"Reveal values\" to decode)"
                : d != null ? d : "(no known encoding detected)");
        decoded.setCaretPosition(0);
    }

    /** One row: the bare value. Several rows: "name<TAB>value" lines. Never wrapped, never padded. */
    static String copyText(List<Cap> sel) {
        return sel.size() == 1 ? sel.get(0).value()
                : sel.stream().map(c -> c.name() + "\t" + c.value()).collect(Collectors.joining("\n"));
    }

    private void copySelected() {
        var sel = selectedCaps();
        if (!sel.isEmpty())
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(copyText(sel)), null);
    }

    /** Freeze every selected value, or unfreeze them all if they are all frozen already. */
    private void toggleFreeze() {
        var sel = selectedCaps();
        boolean freeze = !sel.stream().allMatch(Cap::frozen);
        for (Cap c : sel)
            capturedMap(c).computeIfPresent(c.key(), (k, v) -> new Val(v.value(), v.at(), v.host(), freeze));
        rebuild();
    }

    private void removeSelected() {
        if (capTable.isEditing()) capTable.getCellEditor().cancelCellEditing();
        for (Cap c : selectedCaps()) capturedMap(c).remove(c.key());
        rebuild();
    }

    private void sendToDecoder() {
        for (Cap c : selectedCaps()) api.decoder().sendToDecoder(ByteArray.byteArray(bare(c.value())));
    }

    // ---- decoding of captured values (pure, self-checked) -------------------------------------
    private static final Pattern JWT = Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");

    /** Authorization-style values carry the token after "Bearer ". */
    static String bare(String v) {
        v = v.trim();
        return v.regionMatches(true, 0, "bearer ", 0, 7) ? v.substring(7).trim() : v;
    }

    private static byte[] b64(String s) { return Base64.getUrlDecoder().decode(s.replace('+', '-').replace('/', '_')); }

    private static String utf8(byte[] b) { return new String(b, StandardCharsets.UTF_8); }

    private static byte[] inflate(byte[] b) throws java.io.IOException {
        try (var in = new InflaterInputStream(new ByteArrayInputStream(b))) { return in.readAllBytes(); }
    }

    static boolean isJwt(String raw) {
        String v = bare(raw);
        if (!v.startsWith("eyJ") || !JWT.matcher(v).matches()) return false;
        try {
            return Json.parse(utf8(b64(v.substring(0, v.indexOf('.'))))) instanceof Map<?, ?> m && m.containsKey("alg");
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean printable(String t) {
        return !t.isEmpty() && t.indexOf('�') < 0
                && t.chars().noneMatch(c -> c < 0x20 && c != '\n' && c != '\r' && c != '\t');
    }

    /** Readable form of a JWT, a Flask/itsdangerous signed cookie, base64 or URL-encoded text; null if none fits. */
    static String decode(String raw) {
        String v = bare(raw);
        try {
            if (isJwt(v)) {
                String[] p = v.split("\\.", -1);
                Object payload = Json.parse(utf8(b64(p[1])));
                var sb = new StringBuilder("JWT\nheader:\n").append(Json.pretty(Json.parse(utf8(b64(p[0])))))
                        .append("\npayload:\n").append(Json.pretty(payload));
                if (payload instanceof Map<?, ?> m)
                    for (String k : new String[]{"iat", "nbf", "exp"})
                        if (m.get(k) instanceof Json.Num n)
                            sb.append('\n').append(k).append(": ")
                                    .append(Instant.ofEpochSecond((long) Double.parseDouble(n.raw()))).append(" UTC");
                return sb.append("\nsignature: ").append(b64(p[2]).length).append(" bytes").toString();
            }
            boolean z = v.startsWith(".");
            String[] p = (z ? v.substring(1) : v).split("\\.", -1);
            if (p.length == 3 && p[0].matches("[A-Za-z0-9_-]+") && !p[1].isEmpty()) {
                byte[] body = b64(p[0]);
                Object json = Json.parse(utf8(z ? inflate(body) : body));
                long ts = new BigInteger(1, b64(p[1])).longValue();
                return "Signed cookie (Flask/itsdangerous" + (z ? ", zlib" : "") + ")\npayload:\n" + Json.pretty(json)
                        + "\nsigned: " + Instant.ofEpochSecond(ts) + " UTC\nsignature: " + b64(p[2]).length + " bytes";
            }
        } catch (RuntimeException | java.io.IOException e) {
            // not that encoding: try the generic ones
        }
        try {
            if (v.matches("[A-Za-z0-9+/_-]{16,}={0,2}")) {
                byte[] bytes = b64(v);
                String t = utf8(bytes);
                if (printable(t)) {
                    try { return "base64 -> JSON\n" + Json.pretty(Json.parse(t)); }
                    catch (RuntimeException e) { return "base64 -> text\n" + t; }
                }
                return "base64 -> " + bytes.length + " bytes (first 64, hex)\n"
                        + HexFormat.of().formatHex(Arrays.copyOf(bytes, Math.min(bytes.length, 64)));
            }
        } catch (RuntimeException e) {
            // not base64
        }
        try {
            return v.matches("(?s).*%[0-9A-Fa-f]{2}.*") ? "URL-decoded\n" + URLDecoder.decode(v, StandardCharsets.UTF_8) : null;
        } catch (IllegalArgumentException e) {
            return null; // a stray %XX that isn't valid hex (e.g. "%g7"): not URL-encoded after all, don't crash the EDT
        }
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static void layoutAll(Component c) { // no window in headless mode, so lay the tree out by hand
        if (c instanceof Container k) {
            k.doLayout();
            for (Component ch : k.getComponents()) layoutAll(ch);
        }
    }

    /** Layout check without Burp: sample data (a long wrapping cookie, a JWT header, a risky tool ticked) -> PNG. */
    private static void renderSample(HeadMaster cf, JComponent ui, String png, String jwt,
                                     java.util.function.Function<String, String> enc) throws Exception {
        var rnd = new Random(1);
        var big = new StringBuilder();
        for (int i = 0; i < 700; i++) big.append(Integer.toString(rnd.nextInt(36), 36));
        var zb = new java.io.ByteArrayOutputStream();
        try (var z = new java.util.zip.DeflaterOutputStream(zb)) {
            z.write(("{\"_permanent\":true,\"user\":{\"email\":\"a@b.c\",\"role\":\"admin\",\"seen\":1796656458.4,\"token\":\""
                    + big + "\"}}").getBytes(StandardCharsets.UTF_8));
        }
        String stamp = Base64.getUrlEncoder().withoutPadding().encodeToString(BigInteger.valueOf(1796654205L).toByteArray());
        String cookie = "." + Base64.getUrlEncoder().withoutPadding().encodeToString(zb.toByteArray()) + "." + stamp
                + ".c2lnbmF0dXJlc2lnbmF0dXJl";
        cf.hdrs = Map.of("authorization", "Authorization", "x-csrf-token", "X-CSRF-Token");
        put(cf.sessions.forHost("app.example.org").cookies, "session", cookie, "app.example.org");
        put(cf.sessions.forHost("app.example.org").cookies, "theme", "dark", "app.example.org");
        put(cf.sessions.forHost("api.example.org").headers, "authorization", "Bearer " + jwt, "api.example.org");
        put(cf.sessions.forHost("app.example.org").headers, "x-csrf-token", "k3J9x0pQ", "app.example.org");
        cf.hosts.add(true, "app.example.org");
        cf.hosts.add(false, "login.example.net");
        cf.hosts.add(false, "cdn.example.com");
        cf.toolBoxes.get(ToolType.REPEATER).setSelected(true);
        cf.updateToolWarn();
        cf.rule = new RuleInfo(RuleState.ON, "Scanner, Intruder, Extensions, Proxy");
        cf.rebuild();
        cf.capTable.setRowSelectionInterval(0, 0);
        int w = Integer.getInteger("hm.w", 1500), h = 1000;
        ui.setSize(w, h);
        layoutAll(ui);
        cf.fitRows();
        layoutAll(ui);
        var img = new java.awt.image.BufferedImage(w, h, java.awt.image.BufferedImage.TYPE_INT_RGB);
        var g = img.createGraphics();
        g.setColor(Color.WHITE);
        g.fillRect(0, 0, w, h);
        ui.paint(g);
        g.dispose();
        javax.imageio.ImageIO.write(img, "png", new java.io.File(png));
        System.out.println("wrote " + png);
    }

    // ---- self-check: java -ea -cp out;burpsuite.jar HeadMaster ------------------------------
    public static void main(String[] a) throws Exception {
        var jar = new LinkedHashMap<String, String>();
        jar.put("sid", "NEW");
        assert merge(null, jar).equals("sid=NEW");
        assert merge("sid=OLD; theme=dark", jar).equals("sid=NEW; theme=dark");
        assert merge("theme=dark; x=1=2", jar).equals("theme=dark; x=1=2; sid=NEW"); // '=' in value survives
        assert parse("a=1; b=2=3").equals(Map.of("a", "1", "b", "2=3"));
        assert parse(null).isEmpty();
        var st = parseStatics("# flag\nX-Pentest: Acme: ENG-1\n\n-Server\nbogus line\n");
        assert st.size() == 2;
        assert st.get(0)[0].equals("X-Pentest") && st.get(0)[1].equals("Acme: ENG-1"); // ':' in value survives
        assert st.get(1)[0].equals("Server") && st.get(1)[1] == null;
        assert ignoredStatics("dsfg\nasdf\n") == 2 && parseStatics("dsfg\nasdf\n").isEmpty();  // no colon: reported, not silent
        assert ignoredStatics("# c\n\nX-A: 1\n-Server\n") == 0 && ignoredStatics("X-A: 1\n-\nbogus") == 2;

        assert toRegex(" app.example.org ").equals("app\\.example\\.org");
        assert toRegex("*.example.org").equals(".*\\.example\\.org");
        assert toRegex("app\\.example\\.org").equals("app\\.example\\.org"); // already a regex: untouched
        assert toRegex("corp_sso.example.com").equals("corp_sso\\.example\\.com"); // '_' host: dots escaped, not raw-regex wildcards
        assert toRegex("(a|b)\\.com").equals("(a|b)\\.com");
        // converted patterns must be anchored full matches that do not leak to look-alike hosts
        var ci = Pattern.CASE_INSENSITIVE;
        assert Pattern.compile(toRegex("app.example.org"), ci).matcher("APP.example.org").matches();
        assert !Pattern.compile(toRegex("app.example.org"), ci).matcher("app.example.org.evil.io").matches();
        assert !Pattern.compile(toRegex("app.example.org"), ci).matcher("appXexample.org").matches();
        assert Pattern.compile(toRegex("*.example.org"), ci).matcher("a.b.example.org").matches();
        assert !Pattern.compile(toRegex("*.example.org"), ci).matcher("evilexample.org").matches();
        assert new Row(true, "(unclosed").p == null; // invalid regex never matches, never throws

        // host table model (headless: no store, no Burp): tick state drives inScope, discovered hosts are "known"
        var cf = new HeadMaster();
        var ui = cf.buildUi();
        assert !cf.inScope("app.example.org");                    // nothing ticked = inactive
        cf.hosts.add(true, "app.example.org");
        cf.hosts.add(false, "cdn.example.com");                       // e.g. auto-discovered
        cf.hosts.add(true, "(unclosed");                              // invalid: ignored, no throw
        assert cf.inScope("APP.example.org") && !cf.inScope("cdn.example.com");
        assert cf.knownHost("cdn.example.com") && !cf.knownHost("other.example.com");
        assert !cf.inScope("app.example.org.evil.io");
        cf.hosts.setAll(true);
        assert cf.inScope("cdn.example.com");
        cf.hosts.setAll(false);
        assert !cf.inScope("app.example.org");
        cf.hostTable.setRowSelectionInterval(0, 0);
        cf.move(1);
        assert cf.hosts.rows.get(1).pat.equals("app\\.example\\.org") && cf.hosts.rows.get(0).pat.equals("cdn\\.example\\.com");
        cf.hosts.setValueAt("*.example.org", 1, 1);                  // edit goes through the same conversion
        cf.hosts.setValueAt(true, 1, 0);
        assert cf.inScope("a.example.org") && !cf.inScope("example.org");

        // rule status/toggle against the shape Burp exports (default rule copied from this project's real export)
        String exp = "{\"project_options\":{\"sessions\":{\"session_handling_rules\":{\"rules\":[{\"actions\":[{\"enabled\":true,"
                + "\"match_cookies\":\"all_except\",\"type\":\"use_cookies\"}],\"description\":\"Use cookies from Burp's cookie jar\","
                + "\"enabled\":true,\"exclude_from_scope\":[],\"named_params\":[],\"restrict_scope_to_named_params\":false,"
                + "\"tools_scope\":[\"Scanner\"],\"url_scope\":\"all\",\"n\":1.5e3,\"z\":null}]}}}}";
        assert Json.write(Json.parse(exp)).equals(exp);                               // lossless: order, numbers, null, nesting
        String esc = "{\"a\":\"x\\\"y\\\\z\\n\\u0041\"}";
        assert Json.parse(esc).equals(Json.parse(Json.write(Json.parse(esc))));       // escapes survive a round trip
        assert analyze(exp).state() == RuleState.ABSENT;
        assert analyze("{}").state() == RuleState.ABSENT;                              // nothing to find, no throw
        // an EXACT HeadMaster rule (an invoke_extension action named HeadMaster), rule-level disabled
        String mine = exp.replace("\"rules\":[", "\"rules\":[{\"actions\":[{\"action_name\":\"HeadMaster\",\"enabled\":true,"
                + "\"type\":\"invoke_extension\"}],\"enabled\":false,\"tools_scope\":[\"Scanner\",\"Intruder\"]},");
        assert analyze(mine).state() == RuleState.OFF;
        var on = analyze(withEnabled(mine, true));
        assert on.state() == RuleState.ON && on.tools().equals("Scanner, Intruder");
        assert analyze(withEnabled(withEnabled(mine, true), false)).state() == RuleState.OFF;
        assert withEnabled(exp, false).equals(exp);                                    // other rules are never touched
        assert withEnabled(mine, true).contains("\"enabled\":true,\"match_cookies\"");  // default rule still intact
        // one-click create: appended last, enabled, Scanner only, existing rules byte-for-byte untouched, shape = Burp's own
        String added = withRule(exp);
        assert analyze(added).state() == RuleState.ON && analyze(added).tools().equals("Scanner");
        assert rulesOf(Json.parse(added)).size() == 2 && added.startsWith(exp.substring(0, exp.length() - 5));
        assert added.contains("\"type\":\"invoke_extension\"") && added.contains("\"action_name\":\"HeadMaster\"");
        assert Json.write(Json.parse(added)).equals(added);                            // what we write is what we read back
        assert withEnabled(added, false).startsWith(exp.substring(0, exp.length() - 5)); // the toggle then finds and flips it
        assert analyze(withEnabled(added, false)).state() == RuleState.OFF;
        assert analyze(withRule("{\"project_options\":{\"sessions\":{\"session_handling_rules\":{\"rules\":[]}}}}")).state()
                == RuleState.ON;                                                          // an empty rules list works too

        // banner: OFF until the rule is enabled AND a host is ticked
        cf.guide();
        assert cf.banner.getText().contains("OFF");
        assert cf.ruleBtn.getFont().isBold() && cf.ruleBtn.getText().equals("Add rule");
        var initialColor = cf.banner.getBackground();
        cf.pulseBright = !cf.pulseBright;
        cf.paintMissingRule();
        assert !initialColor.equals(cf.banner.getBackground());
        cf.rule = new RuleInfo(RuleState.OFF, "");
        cf.guide();
        assert cf.ruleBtn.getText().equals("Enable") && cf.banner.getBackground().equals(new Color(0xDDDDDD));
        cf.rule = new RuleInfo(RuleState.ON, "Scanner");
        cf.hosts.setAll(false);
        cf.guide();
        assert cf.banner.getText().contains("no host is ticked");
        cf.hosts.setAll(true);
        // HM-06(c): ON + ticked but nothing modified yet is "Armed", not "LIVE"
        assert cf.banner.getText().contains("Armed") && cf.banner.getText().contains("Scanner") && !cf.banner.getText().contains("LIVE");
        cf.changed.incrementAndGet();
        cf.guide();
        assert cf.banner.getText().contains("LIVE") && cf.banner.getText().contains("Scanner");
        // HM-06(d): while the rule poll is failing, the banner admits it doesn't know the state
        cf.pollFailed = true;
        cf.guide();
        assert cf.banner.getText().contains("Rule status unknown");
        cf.pollFailed = false;
        cf.guide();

        // risky "Learn from" tools: warning appears as soon as one is ticked, and rides on the LIVE banner
        cf.toolBoxes.get(ToolType.PROXY).setSelected(true);
        cf.toolBoxes.get(ToolType.SCANNER).setSelected(true);
        cf.updateToolWarn();
        assert !cf.toolWarn.isVisible();                                   // Proxy + Scanner only: no warning
        cf.toolBoxes.get(ToolType.REPEATER).setSelected(true);
        cf.updateToolWarn();
        cf.guide();
        assert cf.toolWarn.isVisible() && cf.toolWarn.getText().contains("Repeater");
        assert cf.banner.getText().contains("also learning from Repeater");
        cf.toolBoxes.get(ToolType.INTRUDER).setSelected(true);
        cf.updateToolWarn();
        assert cf.toolWarn.getText().contains("Intruder, Repeater") && cf.toolWarn.getText().contains("these");
        cf.toolBoxes.get(ToolType.REPEATER).setSelected(false);
        cf.toolBoxes.get(ToolType.INTRUDER).setSelected(false);
        cf.updateToolWarn();
        cf.guide();
        assert !cf.toolWarn.isVisible() && !cf.banner.getText().contains("also learning");

        // decoding of captured values
        java.util.function.Function<String, String> enc =
                s -> Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
        String jwt = enc.apply("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + enc.apply("{\"sub\":\"1\",\"exp\":1796654205}") + ".c2ln";
        assert isJwt(jwt) && isJwt("Bearer " + jwt) && !isJwt("abc.def.ghi") && !isJwt("a.b") && !isJwt("eyJ.x.y");
        String dj = decode("Bearer " + jwt);
        assert dj.startsWith("JWT") && dj.contains("\"alg\": \"HS256\"") && dj.contains("exp: 2026-")
                && dj.contains("signature: 3 bytes");
        var zb = new java.io.ByteArrayOutputStream();
        try (var z = new java.util.zip.DeflaterOutputStream(zb)) {
            z.write("{\"_permanent\":true,\"user\":{\"email\":\"a@b.c\"}}".getBytes(StandardCharsets.UTF_8));
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        String stamp = Base64.getUrlEncoder().withoutPadding().encodeToString(BigInteger.valueOf(1796654205L).toByteArray());
        String flask = "." + Base64.getUrlEncoder().withoutPadding().encodeToString(zb.toByteArray()) + "." + stamp + ".c2lnbmF0dXJl";
        String df = decode(flask);
        assert df.startsWith("Signed cookie (Flask/itsdangerous, zlib)") && df.contains("a@b.c") && df.contains("signed: 2026-");
        assert decode(enc.apply("{\"a\":1}") + "." + stamp + ".c2ln").startsWith("Signed cookie (Flask/itsdangerous)\n");
        assert decode(enc.apply("hello world, this is text")).startsWith("base64 -> text");
        assert decode(enc.apply("{\"alpha\":1,\"beta\":[1,2]}")).startsWith("base64 -> JSON");
        assert decode(Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[20])).startsWith("base64 -> 20 bytes");
        assert decode("plain") == null && decode("a%20b").equals("URL-decoded\na b");
        assert Json.pretty(Json.parse("{\"a\":[1,{\"b\":2}],\"c\":{}}"))
                .equals("{\n  \"a\": [\n    1,\n    {\n      \"b\": 2\n    }\n  ],\n  \"c\": {}\n}");
        assert copyText(List.of(new Cap("cookie", "s", "s", "h", 0, "VAL", false))).equals("VAL");       // one row: just the value
        assert copyText(List.of(new Cap("cookie", "a", "a", "h", 0, "1", false), new Cap("header", "b", "B", "h", 0, "2", false)))
                .equals("a\t1\nB\t2");

        // the session survives a reload: dump -> load gives back the same values, hosts and change times
        var c1 = new ConcurrentHashMap<String, Val>();
        var h1 = new ConcurrentHashMap<String, Val>();
        c1.put("session", new Val(".eJw=.x\ty;é", 1234L, "app.example.org"));
        h1.put("authorization", new Val("Bearer a.b.c", 99L, "api.example.org", true));   // frozen survives a reload
        var c2 = new ConcurrentHashMap<String, Val>();
        var h2 = new ConcurrentHashMap<String, Val>();
        loadJar(dumpJar(c1, h1) + "garbage\nbad\tline\n", c2, h2);
        assert c2.equals(c1) && h2.equals(h1);
        loadJar("", c2, h2);
        assert c2.equals(c1);                                               // empty save changes nothing

        // freeze: later values (and a logout drop) don't replace a frozen one; unfreezing lets the next one in
        var fj = new ConcurrentHashMap<String, Val>();
        put(fj, "session", "v1", "h");
        fj.compute("session", (k, v) -> new Val(v.value(), v.at(), v.host(), true));
        put(fj, "session", "v2", "h");
        assert fj.get("session").value().equals("v1") && fj.get("session").frozen();
        fj.compute("session", (k, v) -> new Val(v.value(), v.at(), v.host(), false));
        put(fj, "session", "v2", "h");
        assert fj.get("session").value().equals("v2");
        loadJar("cookie\told\t1\th\t" + Base64.getEncoder().encodeToString("x".getBytes()) + "\n", fj, fj); // 5-field save from before
        assert fj.get("old").equals(new Val("x", 1L, "h", false));

        // rules engine (pure parts): templates, nesting, replacement escaping, the text format, saving, validation
        UnaryOperator<String> ck = nm -> nm.equals("sid") ? "S$1\\x" : null;
        UnaryOperator<String> hd = nm -> nm.equals("x-t") ? "T" : null;
        assert expand("a-${uuid}", ck, hd, 7, false).matches("a-[0-9a-f-]{36}");
        assert expand("${rand:8}", ck, hd, 7, false).matches("[0-9a-f]{8}") && expand("${rand}", ck, hd, 7, false).length() == 16;
        assert expand("${rand:999}", ck, hd, 7, false).length() == 256;
        assert expand("${epoch}|${epochms}|${iso}", ck, hd, 7, false).matches("\\d{10}\\|\\d{13}\\|\\d{4}-\\d\\d-\\d\\dT[\\d:]+Z");
        assert expand("n=${counter}", ck, hd, 7, false).equals("n=7");
        assert expand("${b64:hi}|${unb64:aGk=}|${url:a b&c}|${unurl:a+b%26c}", ck, hd, 1, false).equals("aGk=|hi|a+b%26c|a b&c");
        assert expand("${sha256:abc}", ck, hd, 1, false).equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert expand("${cookie:sid}|${header:x-t}|${cookie:nope}|", ck, hd, 1, false).equals("S$1\\x|T||");   // lookups; '$' and '\' stay literal
        assert expand("${b64:${cookie:sid}}", ck, hd, 1, false).equals(Base64.getEncoder().encodeToString("S$1\\x".getBytes()));
        assert expand("${nosuch:1} ${unb64:!!}", ck, hd, 1, false).equals("${nosuch:1} !!"); // unknown kept visibly; bad input kept
        assert expand("x${cookie:sid}$1", ck, hd, 1, true).equals("xS\\$1\\\\x$1");            // replacement: user's $1 live, produced text escaped
        assert replaceIn("tok=12&x", "tok=(\\d+)", "tok=<$1>").equals("tok=<12>&x") && replaceIn("abc", "z", "y") == null;
        assert replaceIn("a.b", "\\.", expand("${cookie:sid}", ck, hd, 1, true)).equals("aS$1\\xb");   // value with $ and \ is inserted verbatim
        var rl = parseRule("SET HEADER X-Req-Id = ${uuid}");
        assert rl.equals(new RRule(true, RAct.SET, RTgt.HEADER, "X-Req-Id", "", "${uuid}")) && ruleText(rl).equals("SET HEADER X-Req-Id = ${uuid}");
        var rr = parseRule("replace query token /ab\\/c(\\d+)/ = x$1");
        assert rr.equals(new RRule(true, RAct.REPLACE, RTgt.QUERY, "token", "ab/c(\\d+)", "x$1")) && parseRule(ruleText(rr)).equals(rr);
        assert parseRule("REPLACE BODY /a/ = b").equals(new RRule(true, RAct.REPLACE, RTgt.BODY, "", "a", "b"));
        assert parseRule("REMOVE COOKIE c").equals(new RRule(true, RAct.REMOVE, RTgt.COOKIE, "c", "", ""));
        assert parseRule("SET HEADER no equals") == null && parseRule("FLY HEADER x") == null && parseRule("") == null && parseRule("REPLACE QUERY q /open") == null;
        assert rl.problem() == null && rr.problem() == null
                && new RRule(true, RAct.SET, RTgt.BODY, "", "", "x").problem().contains("Replace only")
                && new RRule(true, RAct.SET, RTgt.HEADER, " ", "", "x").problem().contains("needs a name")
                && new RRule(true, RAct.REPLACE, RTgt.BODY, "", "", "x").problem().contains("regex")
                && new RRule(true, RAct.REPLACE, RTgt.BODY, "", "(", "x").problem().startsWith("Bad regex");
        var saved = List.of(rl, new RRule(false, RAct.REPLACE, RTgt.BODY, "", "a\tb\n(c)", "line1\nline2 é$"));
        assert loadRules(dumpRules(saved) + "junk\n1\tNOPE\tHEADER\t\t\t\n").equals(saved);          // exact round trip, bad lines skipped
        cf.rulesModel.rows.clear();
        cf.rulesModel.rows.addAll(List.of(rl, rr, new RRule(false, RAct.REMOVE, RTgt.HEADER, "Server", "", ""),
                new RRule(true, RAct.SET, RTgt.BODY, "", "", "broken")));
        cf.rulesModel.changed();
        assert cf.rules.equals(List.of(rl, rr));                                                   // disabled and broken rules never run
        assert cf.status.getText().contains("2 rule(s)");
        cf.rulesModel.setValueAt(true, 2, 0);
        assert cf.rules.size() == 3 && cf.rules.get(2).name().equals("Server");
        cf.rulesTable.setRowSelectionInterval(2, 2);
        cf.moveRule(-1);
        assert cf.rulesModel.rows.get(1).name().equals("Server") && cf.rules.get(1).name().equals("Server"); // order is the table's
        // the divider can always move, and neither side is squeezed below its minimum (half-width Burp window)
        var sp = cf.splitPane;
        cf.ui.setSize(900, 800);
        layoutAll(cf.ui);
        int lo = sp.getMinimumDividerLocation(), hi = sp.getMaximumDividerLocation(); // the range a mouse drag may use
        assert lo <= 320 && hi - lo >= 200 : "divider frozen: " + lo + ".." + hi;
        assert hi >= sp.getWidth() - 320 - sp.getDividerSize() : "hosts panel can't keep its width: " + hi;
        cf.rulesModel.rows.clear();
        cf.rulesModel.changed();
        assert cf.rules.isEmpty() && !cf.status.getText().matches(".*\\| \\d+ rule\\(s\\).*");

        // captured-values table: rows from the jars, unchanged values keep their timestamp, multi-row remove
        cf.sessions.jars.clear();
        put(cf.sessions.forHost("app.example.org").cookies, "session", flask, "app.example.org");
        put(cf.sessions.forHost("app.example.org").headers, "authorization", "Bearer " + jwt, "app.example.org");
        cf.hdrs = Map.of("authorization", "Authorization");
        cf.rebuild();
        assert cf.caps.rows.size() == 2 && cf.caps.rows.get(0).kind().equals("cookie")
                && cf.caps.rows.get(1).name().equals("Authorization");
        var first = cf.sessions.forHost("app.example.org").cookies.get("session");
        put(cf.sessions.forHost("app.example.org").cookies, "session", flask, "app.example.org");
        assert cf.sessions.forHost("app.example.org").cookies.get("session") == first;                              // same value: same entry, same "Updated"
        // HM-12: values are masked until Reveal is on — the decoded pane AND the double-click editor are gated, not just the cell.
        cf.revealValues = false;
        cf.capTable.setRowSelectionInterval(0, 0);
        assert cf.decoded.getText().contains("Reveal");                 // masked by default: the decoded secret is not shown
        assert cf.capTable.editCellAt(0, 4, new java.awt.event.MouseEvent(cf.capTable, 0, 0, 0, 1, 1, 2, false))
                && cf.capTable.getEditorComponent() instanceof javax.swing.JTextArea mta
                && mta.getText().equals(mask(flask));                   // double-click shows the mask, not the token
        cf.capTable.removeEditor();
        cf.revealValues = true;                                         // turn Reveal on
        cf.onCapSelection();
        assert cf.decoded.getText().startsWith("Signed cookie");
        cf.capTable.setRowSelectionInterval(1, 1);
        assert cf.decoded.getText().startsWith("JWT");
        assert cf.capTable.editCellAt(1, 4, new java.awt.event.MouseEvent(cf.capTable, 0, 0, 0, 1, 1, 2, false))
                && cf.capTable.getEditorComponent() instanceof javax.swing.JTextArea ta
                && ta.getText().equals("Bearer " + jwt);                // reveal on: double-click opens the exact, copyable value
        cf.capTable.removeEditor();
        cf.revealValues = false;                                        // leave masking on (its default)
        cf.capTable.setRowSelectionInterval(0, 1);
        cf.removeSelected();
        assert cf.sessions.forHost("app.example.org").cookies.isEmpty() && cf.sessions.forHost("app.example.org").headers.isEmpty() && cf.caps.rows.isEmpty();

        var isolated = new Sessions("isolated");
        var app = isolated.forHost("app.example.org");
        var apiHost = isolated.forHost("api.example.org");
        assert app == isolated.forHost("APP.EXAMPLE.ORG") && app != apiHost;
        app.cookies.put("sid", new Val("A", 1, "app.example.org", true));
        apiHost.cookies.put("sid", new Val("B", 2, "api.example.org"));
        apiHost.headers.put("authorization", new Val("token", 2, "api.example.org"));
        assert app.headers.isEmpty();
        var restored = new Sessions("isolated");
        restored.restore(isolated.dump());
        assert restored.forHost("app.example.org").cookies.get("sid").value().equals("A");
        assert restored.forHost("api.example.org").cookies.get("sid").value().equals("B");
        var grouped = new Sessions("groups\napp.example.org, API.example.org");
        grouped.restore(isolated.dump());
        assert grouped.forHost("api.example.org") == grouped.forHost("app.example.org");
        assert grouped.forHost("api.example.org").cookies.get("sid").frozen();
        assert grouped.forHost("other.example.org").headers.isEmpty();
        var split = new Sessions("isolated");
        split.restore(grouped.dump());
        assert split.forHost("app.example.org").headers.isEmpty();
        assert split.forHost("api.example.org").cookies.isEmpty();
        var old = new Sessions("legacy");
        old.restore(grouped.dump());
        assert old.forHost("other.example.org").cookies.containsKey("sid");
        for (String invalid : List.of("a b\nB c", "*.org b", "a", "a:80 b")) {
            try { new Sessions("groups\n" + invalid); throw new AssertionError(invalid); }
            catch (IllegalArgumentException expected) { }
        }
        cf.sessions = restored;
        cf.rebuild();
        cf.capTable.setRowSelectionInterval(0, 0);
        cf.rebuild();
        assert cf.selectedCaps().size() == 1;
        cf.removeSelected();
        assert restored.forHost("api.example.org").cookies.isEmpty();
        assert restored.forHost("app.example.org").cookies.containsKey("sid");
        cf.sessions = new Sessions("isolated");
        cf.rebuild();

        // static headers: unusable lines are reported; hint when the rule's tools lack Proxy (statics would miss browser traffic)
        assert activityText(0, 0, 0, 0, "").contains("not called") && activityText(5, 0, 0, 0, "").contains("no request was for a ticked host");
        assert activityText(5, 3, 2, 1, "12:00:01 a.example.org/x")
                .equals("rule called 5x, matched 3 on ticked host(s), modified 2, unchanged 1, last 12:00:01 a.example.org/x");
        assert activityText(5, 3, 0, 3, "").endsWith("modified 0, unchanged 3"); // matched but no change: no overstating, no "last"
        // tab dot: only while another tab is showing, cleared when ours is opened, works with Burp's custom tab label too
        var tp = new JTabbedPane();
        tp.addTab("Other", new JPanel());
        tp.addTab("HeadMaster", cf.ui);
        tp.setSelectedIndex(1);
        cf.setDot(true, "x");
        assert tp.getIconAt(1) == null;                                     // already looking at it: no dot
        tp.setSelectedIndex(0);
        cf.setDot(true, "new host");
        assert tp.getIconAt(1) != null && "new host".equals(tp.getToolTipTextAt(1));
        tp.setSelectedIndex(1);
        assert tp.getIconAt(1) == null;                                     // opened: cleared
        var tabLabel = new JLabel("HeadMaster");
        tp.setTabComponentAt(1, tabLabel);
        tp.setSelectedIndex(0);
        cf.setDot(true, "again");
        assert tabLabel.getIcon() != null;                                  // custom tab component: its label gets the dot
        tp.setSelectedIndex(1);
        assert tabLabel.getIcon() == null;
        // status field: selectable, stable, not rewritten while text is selected
        cf.setStatus("active: 1 host rule(s)");
        assert !cf.status.isEditable() && cf.status.getText().startsWith("active: 1 host rule(s) | rule ");
        cf.status.select(0, 6);
        String before = cf.status.getText();
        cf.setStatus("changed while selecting");
        assert cf.status.getText().equals(before);                          // selection is never stolen
        cf.status.select(0, 0);
        cf.renderStatus();
        assert cf.status.getText().startsWith("changed while selecting");
        // Tools-scope boxes: shown from the rule (greyed unless enabled), written back in Burp's order, other names kept
        String sc = withRule(exp);
        assert withTools(sc, new LinkedHashSet<>(List.of("Proxy", "Scanner", "Burp AI"))).contains("\"tools_scope\":[\"Scanner\",\"Burp AI\",\"Proxy\"]");
        assert knownTools(analyze(withTools(sc, Set.of("Target", "Extensions")))).equals(new LinkedHashSet<>(List.of("Target", "Extensions")));
        assert withTools(exp, Set.of("Proxy")).equals(exp);                                     // other rules' scope untouched
        assert withTools(sc.replace("\"Scanner\"],\"url", "\"Scanner\",\"Future Tool\"],\"url"), Set.of("Proxy")).contains("[\"Future Tool\",\"Proxy\"]");
        assert analyze(withEnabled(withTools(sc, Set.of("Proxy")), false)).tools().equals("Proxy"); // a disabled rule still shows its tools
        cf.rule = new RuleInfo(RuleState.ON, "Scanner, Proxy");
        cf.guide();
        assert cf.scopeBoxes.size() == 8 && cf.scopeBoxes.values().stream().allMatch(JCheckBox::isEnabled);
        assert cf.scopeBoxes.get("Proxy").isSelected() && cf.scopeBoxes.get("Scanner").isSelected() && !cf.scopeBoxes.get("Target").isSelected();
        // risky tools (they carry a cookie someone chose on purpose): yellow while ticked, explanation on hover always
        cf.rule = new RuleInfo(RuleState.ON, "Scanner, Extensions");
        cf.guide();
        var ext = cf.scopeBoxes.get("Extensions");
        assert ext.isOpaque() && ext.getBackground().equals(WARN_YELLOW) && ext.getToolTipText().contains("Autorize")
                && ext.getToolTipText().contains("Caution");
        assert !WARN_YELLOW.equals(cf.scopeBoxes.get("Scanner").getBackground()) && cf.scopeBoxes.get("Scanner").getToolTipText() != null;
        assert !cf.scopeBoxes.get("Intruder").isOpaque() && cf.scopeBoxes.get("Intruder").getToolTipText().contains("Before ticking");
        assert RULE_RISK.keySet().equals(Set.of("Extensions", "Intruder", "Repeater"));
        cf.rule = new RuleInfo(RuleState.OFF, "Proxy");
        cf.guide();
        assert cf.scopeBoxes.values().stream().noneMatch(JCheckBox::isEnabled) && cf.scopeBoxes.get("Proxy").isSelected(); // greyed
        cf.rule = new RuleInfo(RuleState.ABSENT, "");
        cf.guide();
        assert cf.scopeBoxes.values().stream().noneMatch(b -> b.isEnabled() || b.isSelected());
        cf.ruleBusy = true;
        cf.rule = new RuleInfo(RuleState.ON, "Scanner");
        cf.guide();
        assert cf.scopeBoxes.values().stream().noneMatch(JCheckBox::isEnabled) && !cf.ruleBtn.isEnabled(); // greyed during a write
        cf.ruleBusy = false;

        for (String text : new String[]{"dsfg\nasdf", "X-Pentest: ENG-1"}) { // what apply() does, minus the Burp store
            cf.statics = parseStatics(text);
            cf.staticBad = ignoredStatics(text);
            cf.rule = new RuleInfo(RuleState.ON, "Scanner");
            cf.hosts.changed();
            if (text.startsWith("dsfg")) assert cf.status.getText().contains("2 static header line(s) IGNORED");
            else assert !cf.status.getText().contains("IGNORED") && cf.steps[2].getText().contains("tick Proxy");
        }
        cf.rule = new RuleInfo(RuleState.ON, "Scanner, Proxy");
        cf.guide();
        assert !cf.steps[2].getText().contains("tick Proxy");
        cf.statics = List.of();

        // ---- fixes HM-01..HM-12: pure-helper checks ------------------------------------------------------------------
        // HM-01: the followed session goes on a plaintext request only with the explicit opt-in; statics are not gated here
        assert injectFollowed(true, false) && injectFollowed(true, true);   // TLS: always
        assert !injectFollowed(false, false) && injectFollowed(false, true); // HTTP: only when opted in

        // HM-02: the follow allowlist prunes captured cookies too (symmetric to the header prune)
        cf.sessions = new Sessions("isolated");
        cf.names = Set.of("keep");
        var pruneJar = cf.sessions.forHost("prune.example.org").cookies;
        pruneJar.put("keep", new Val("1", 0, "prune.example.org"));
        pruneJar.put("drop", new Val("2", 0, "prune.example.org"));
        cf.pruneCookies();
        assert pruneJar.containsKey("keep") && !pruneJar.containsKey("drop"); // excluded gone, kept remains
        cf.names = Set.of();                                                  // blank allowlist = follow all = prune nothing
        pruneJar.put("drop", new Val("2", 0, "prune.example.org"));
        cf.pruneCookies();
        assert pruneJar.containsKey("drop");
        cf.sessions = new Sessions("isolated");

        // HM-03: pause toggle flips the flag; overwrite warning fires only on a real change from another host/source
        cf.pauseBtn.doClick();
        assert cf.capturePaused && cf.pauseBtn.getText().equals("Resume capture");
        cf.pauseBtn.doClick();
        assert !cf.capturePaused && cf.pauseBtn.getText().equals("Pause capture");
        assert overwriteWarn(new Val("a", 0, "h1"), "b", "h2", "response", "response");        // different host
        assert overwriteWarn(new Val("a", 0, "h1"), "b", "h1", "response", "proxy-request");   // same host, different source
        assert !overwriteWarn(new Val("a", 0, "h1"), "a", "h2", "response", "proxy-request");  // value unchanged
        assert !overwriteWarn(new Val("a", 0, "h1", true), "b", "h2", "response", "proxy-request"); // frozen is sacrosanct
        assert !overwriteWarn(null, "b", "h2", null, "response");                              // nothing to overwrite
        assert !overwriteWarn(new Val("a", 0, "h1"), "b", "h1", null, "response");             // same host, no prior source: quiet

        // HM-04: EXACT HeadMaster-rule detection, not a substring of the JSON
        assert isHeadMasterRule(Map.<String, Object>of("actions",
                List.of(Map.of("type", "invoke_extension", "action_name", "HeadMaster"))));
        assert !isHeadMasterRule(Map.<String, Object>of("actions",
                List.of(Map.of("type", "invoke_extension", "action_name", "Other"))));         // (b) different action_name
        assert !isHeadMasterRule(Map.<String, Object>of("description", "HeadMaster"));          // mention only
        String descOnly = exp.replace("\"rules\":[", "\"rules\":[{\"actions\":[{\"action_name\":\"Other\",\"enabled\":true,"
                + "\"type\":\"invoke_extension\"}],\"description\":\"mentions HeadMaster\",\"enabled\":true,\"tools_scope\":[\"Scanner\"]},");
        assert analyze(descOnly).state() == RuleState.ABSENT;                                   // (a) description mention ignored
        String otherType = exp.replace("\"rules\":[", "\"rules\":[{\"actions\":[{\"action_name\":\"HeadMaster\",\"enabled\":true,"
                + "\"type\":\"run_macro\"}],\"enabled\":true,\"tools_scope\":[\"Scanner\"]},");
        assert analyze(otherType).state() == RuleState.ABSENT;                                  // (b) wrong action type
        String actOff = exp.replace("\"rules\":[", "\"rules\":[{\"actions\":[{\"action_name\":\"HeadMaster\",\"enabled\":false,"
                + "\"type\":\"invoke_extension\"}],\"enabled\":true,\"tools_scope\":[\"Scanner\"]},");
        assert analyze(actOff).state() == RuleState.OFF;                                        // (c) disabled action => OFF
        String two = mine.replace("\"rules\":[", "\"rules\":[{\"actions\":[{\"action_name\":\"HeadMaster\",\"enabled\":true,"
                + "\"type\":\"invoke_extension\"}],\"enabled\":true,\"tools_scope\":[\"Repeater\"]},");
        assert headMasterRuleCount(Json.parse(two)) == 2;
        assert withEnabled(two, false).equals(two) && withTools(two, Set.of("Proxy")).equals(two); // (d) 2 rules => writes decline
        assert withEnabled("{}", true).equals("{}") && withTools("{}", Set.of("Proxy")).equals("{}"); // 0 rules => decline

        // HM-05: unrelated rules must be byte-identical across before/after, not merely equal in count
        assert unrelatedRulesUnchanged(exp, withRule(exp));                 // appending our rule leaves others untouched
        assert unrelatedRulesUnchanged(mine, withEnabled(mine, true));      // toggling ours leaves others untouched
        assert !unrelatedRulesUnchanged(exp, exp.replace("\"Scanner\"]", "\"Scanner\",\"Proxy\"]")); // an unrelated rule changed

        // HM-06: the activity summary reflects the FINAL request's headers (set-then-removed does not appear)
        assert headerChanges(List.<String[]>of(new String[]{"Host", "h"}),
                List.<String[]>of(new String[]{"Host", "h"}, new String[]{"X-A", "1"})).equals(List.of("X-A")); // added
        assert headerChanges(List.<String[]>of(new String[]{"Host", "h"}, new String[]{"X-A", "1"}),
                List.<String[]>of(new String[]{"Host", "h"})).equals(List.of("-X-A"));                          // removed
        assert headerChanges(List.<String[]>of(new String[]{"Host", "h"}),
                List.<String[]>of(new String[]{"Host", "h"})).isEmpty();                                        // set then removed
        assert headerChanges(List.<String[]>of(new String[]{"cookie", "a=1"}),
                List.<String[]>of(new String[]{"Cookie", "a=2"})).equals(List.of("Cookie"));                    // changed, final casing

        // HM-08: empty "Learn from" selection survives a reload instead of reverting to defaults
        assert selectedTools(null).defaulted() && selectedTools(null).tools().equals(EnumSet.of(ToolType.PROXY, ToolType.SCANNER));
        assert selectedTools("").defaulted();                                                   // legacy empty = defaults
        assert !selectedTools("none").defaulted() && selectedTools("none").tools().isEmpty();   // sentinel = explicit empty
        assert !selectedTools("PROXY,SCANNER").defaulted()
                && selectedTools("PROXY,SCANNER").tools().equals(EnumSet.of(ToolType.PROXY, ToolType.SCANNER));
        assert selectedTools("REPEATER").tools().equals(EnumSet.of(ToolType.REPEATER));

        // HM-09: duplicate same-name cookies in a request are detectable (name-only identity keeps the last)
        assert hasDuplicateCookieNames("sid=a; sid=b") && !hasDuplicateCookieNames("sid=a; other=b")
                && !hasDuplicateCookieNames(null) && !hasDuplicateCookieNames("");

        // HM-12: captured values are masked (length kept, secret hidden)
        assert mask("").isEmpty() && mask("abcdefghij").equals("•••••• (10 chars)") && mask("x").equals("•••••• (1 chars)");

        if (a.length > 0) renderSample(cf, ui, a[0], jwt, enc); // java -Djava.awt.headless=true ... HeadMaster shot.png
        SwingUtilities.invokeAndWait(() -> {
            assert cf.statusTimer.isRunning();
            cf.refresh();
            assert cf.rebuildTimer.isRunning();
            cf.stopTimers();
            cf.refresh(); // late callback after unload
            assert !cf.rebuildTimer.isRunning() && !cf.statusTimer.isRunning();
        });
        System.out.println("ok (run with -ea)");
    }
}
