# Burp Fingerprint Bridge

Some sites load in a browser but show a block page when you send the same
request through Burp Suite. A possible cause is Burp's TLS fingerprint: the
HTTPS handshake can reveal which network client sent the request. **Burp
Fingerprint Bridge** sends requests for the hosts you select through
[curl-cffi](https://github.com/lexiforest/curl_cffi) with a browser-like TLS
profile, then returns the response to Burp.

The extension works in Burp Community and Professional. Each release JAR
contains its local worker: **you do not need Python, a separate server, or a
Burp Professional license**. Burp Suite 2026.3.3 or newer is the tested and
supported range. Older releases have not been verified. The extension is off
until you add hosts and enable it.

## Quick start

1. In [Releases](https://github.com/ParthShethia25/burp-fingerprint-bridge/releases),
   download **one JAR** that matches your computer:
   `windows`, `linux`, `macos-arm64` (Apple Silicon), or
   `macos-intel` (Intel Mac). Save it anywhere you can find it.
2. Open your existing Burp Suite installation. Go to **Extensions → Installed
   → Add**, set **Extension type** to **Java**, choose the downloaded JAR,
   and click **Next**. A **Fingerprint Bridge** tab appears.
3. Open that tab. Wait for **Worker ready on loopback**. The bundled worker
   runs locally on your computer; no account or external service is needed.
4. In **Hosts**, enter a hostname such as `example.com`. This also includes
   subdomains such as `www.example.com`. Replace the placeholder with a
   host you are authorized to test. Check **Enable for host list** and
   click **Apply**.
5. Send a normal GET request to that host through Burp Proxy or Repeater.
   The **Bridged** counter should increase. Compare the response with the
   same request while the extension is disabled.

Use your usual Burp Proxy listener port (often `8080`). The extension does
not require a new proxy port or a browser proxy change.

The bridge changes transport behavior only for matching hosts. Empty host
lists and unchecked **Enable for host list** leave Burp traffic unchanged.

The worker keeps the caller's `User-Agent` only when the request also carries
`Sec-CH-UA` client hints, so a browser's UA and client hints stay a consistent
pair. Requests without client hints, such as `curl`, use the selected profile's
User-Agent instead of pairing a non-browser UA with browser TLS.
Leave the optional cookie list blank at first. If you have evidence that
specific browser challenge cookies are tied to a different fingerprint,
enter only those cookie names, for example `cf_clearance,__cf_bm`. Those
cookies are then removed only for selected hosts; application cookies remain
intact. The cookie field applies to every host in the list.

## Why this can help

The request still starts in Burp, so you can edit it and inspect the response
with familiar tools. The bridge changes the outgoing connection for selected
hosts and keeps browser UA/client hints consistent with the browser TLS
profile; command-line clients receive the profile's User-Agent instead. It
does not solve every block. See [Limits and
troubleshooting](#limits-and-troubleshooting).

## How it works

```text
Burp tool → Montoya request hook → local authenticated worker → target
          ← spoofed HTTP response ← curl-cffi browser TLS profile
```

For Burp 2026.7+, `RequestToBeSentAction.spoof` replaces Burp's network
send with the worker's response. For Burp 2026.3.3, the compatibility mode
rewrites Burp's one outgoing connection to a local authenticated relay; the
relay sends once to the target and returns its response. The method, path,
body, and ordinary headers remain in the Burp request editor, while the
connection target and bridge metadata point to loopback. This is a
limitation of the older extension API.
Both modes avoid duplicate target sends. Redirects are returned to Burp
rather than followed by the worker. Response bytes are preserved, including
separate `Set-Cookie` headers. The worker never maintains a shared browser
cookie jar.

| Traffic source | Expected behavior |
| --- | --- |
| Proxy, Repeater, Intruder, Burp Scanner/crawler | Routed when Burp emits a Montoya HTTP request event |
| Extensions using Burp's HTTP API | Routed when they use Burp's request engine |
| Turbo Intruder with `Engine.BURP` or `Engine.BURP2` | Uses Burp's HTTP stack and should reach the hook; see [engine documentation](https://github.com/PortSwigger/turbo-intruder/blob/master/docs/engines.md) |
| Turbo Intruder with `Engine.THREADED` or extensions with their own sockets | Uses a separate HTTP stack and does not reach Burp's hook |
| WebSockets and HTTP CONNECT tunnels | Outside this extension's HTTP request hook |

The profile, host list, and cookie list are saved in Burp preferences. The
worker listens on a random loopback port. Current Burp sends an authenticated
worker request directly; compatibility mode signs its relay request with a
short-lived HMAC. It never logs URLs, headers, bodies, or tokens. If the
worker is unavailable, selected traffic fails locally rather than silently
falling back to Burp's usual connection. Capacity is capped at 32 in-flight
requests, requests at 16 MiB, and responses at 32 MiB. The extension does
not retry requests, so non-idempotent methods are not duplicated on a
transport failure.

## Verified behavior

The Windows release bundle was imported into **Community 2026.8** and
**Professional 2026.3.3**. Both were tested through their live Proxy
listeners. Each handled 24 concurrent local GETs and one binary POST with
exactly one target request per input. A GET to a live HTTPS target through
Community's `8080` listener returned HTTP 200. Worker unit tests cover 64 concurrent
requests, redirects, cookie isolation, duplicate `Set-Cookie` headers, and the
User-Agent/client-hint policy.
The Linux and macOS bundles are built and checked on their respective GitHub
Actions runners; a live Burp session on those operating systems has not been
tested yet.

## Settings

The extension reads its initial settings from
`~/.burp-fingerprint-bridge/settings.properties`. You can deploy that file
before first launch or edit the fields in the tab and click **Apply**.

| Key | Meaning |
| --- | --- |
| `hosts` | Comma, space, or semicolon separated hostnames or `*.example.com`; subdomains match automatically. |
| `stripCookies` | Optional cookie names removed from matching requests. |
| `profile` | curl-cffi browser profile, for example `chrome`, `firefox`, or `safari`. |
| `enabled` | Initial state of **Enable for host list**. |

Precedence on load, highest first:

1. Preferences saved with **Apply** in the `fingerprint.bridge.v2.*` namespace.
2. The `settings.properties` seed, if the file exists.
3. The legacy `bridge.*` preferences written by 0.1.x (migration only).

0.2.0 moved saved preferences to a versioned namespace so a stale 0.1.x value
cannot silently override the seed. If you relied on **Apply** without a seed
file, your settings migrate automatically. If a seed exists, it wins once;
**Apply** then persists it in the new namespace.

## Build and test

For development from source, use Java 21 and Python 3.10+. On macOS/Linux,
run `./gradlew build`; on Windows, run `./gradlew.bat build`. Then run:

```text
python -m pip install -r python/requirements.txt
python -m unittest discover -s python -p "test_*.py" -v
```

The source build creates `build/libs/burp-fingerprint-bridge-0.2.0.jar`.
It includes worker source and pinned requirements; this developer build
needs Python 3.10+ and the **Set up and start worker** button. Release JARs
contain a frozen worker executable instead. Optional
read-only live transport check:

```powershell
python python/smoke_live.py https://example.com/
```

To repeat the local Burp integration test, temporarily add `127.0.0.1` to
**Hosts**, enable the extension, and run
`python python/integration_burp.py --proxy http://127.0.0.1:8080`.
This test sends requests only to a local server. Remove `127.0.0.1` from
**Hosts** afterward if you do not need it.

## Playbook: a block on a new engagement

This section is written so an operator or an automated agent can run it end to
end and knows exactly what to configure. Treat a block as a fingerprint
question, not a certificate question: a `403` with an edge reference ID is
generated after TLS completed, so importing a CA or disabling certificate
checks does not change it.

### 0. What to have ready

- Burp Suite 2026.3.3+ (Community or Professional) with this extension loaded.
- Authorization for the target and a browser you can use without the proxy.
- The failing request copied from Burp: method, URL, headers, and cookies.

### 1. Classify the blocker

| Signals in the response | Likely system |
| --- | --- |
| `Reference #18...`, `errors.edgesuite.net`, `Akamai-GRN`, `Server-Timing: ak_p`, `bm_s`/`bm_so`/`bm_sc` | Akamai Bot Manager |
| `cf-ray`, `cf_clearance`, `__cf_bm` | Cloudflare bot management |
| `datadome`, `x-dd-b` | DataDome |
| `_px`, `pxcts` | HUMAN/PerimeterX |
| `incap_ses`, `visid_incap` | Imperva |
| Browser `ERR_CERT_*` | Real TLS trust problem; unrelated to this bridge |
| Origin `500` HTML/JSON | Application or session error, not the edge |

### 2. Reproduce and isolate one variable

Send the same URL with the same cookies and compare:

```text
real browser, no proxy          -> works?
browser through Burp Proxy      -> blocked?
Burp Repeater, HTTP/1.1         -> blocked?
Burp Repeater, HTTP/2           -> blocked?   (Burp can differ per version)
plain curl / script             -> blocked?
fresh browser-minted cookie     -> still blocked?
```

| Pattern | Next check |
| --- | --- |
| Works in the browser, blocked in Burp on one HTTP version only | Transport fingerprint; use HTTP/2 or the bridge |
| Works with a browser cookie, fails with an old one | Challenge token lifetime (Akamai `bm_s` is about 11 minutes) |
| Fails with every client, including a clean browser | IP reputation, rate limit, or account/session |
| Bridge enabled but **Bridged** stays at zero | Host list, **Enable for host list**, or **Apply** was not clicked |
| The block page returns before any JavaScript runs | Header/TLS consistency; keep UA and `Sec-CH-UA` a matching pair |

### 3. Set up the bridge for the engagement

1. Install the JAR for this platform as a **Java** extension. Open the
   **Fingerprint Bridge** tab; the status must read **Worker ready on
   loopback**.
2. In **Hosts**, enter bare hostnames separated by commas: the site itself,
   its API host, and its asset host if they are different domains. Subdomains
   match automatically, so `example.com` also covers `www.example.com`.
3. In **Browser TLS profile**, select the family of the browser you captured
   the request from (`chrome`, `firefox`, `safari`, or a mobile variant).
4. Leave **Strip these bot cookies** empty. Add names only after the evidence
   in step 2 shows a challenge cookie bound to a different fingerprint.
5. Check **Enable for host list** and click **Apply**. Confirm **Bridged**
   increases when you send a request to a listed host.
6. Send the request through Proxy or Repeater. If one upstream HTTP version is
   denied, send it over HTTP/2 or let the bridge relay it.
7. If the engagement ships a seed instead of UI configuration, deploy
   `~/.burp-fingerprint-bridge/settings.properties` before launch:

```properties
hosts=example.com,api.example.com
stripCookies=
profile=chrome
enabled=true
```

The seed keys and the preference precedence are documented in
[Settings](#settings).

### 4. Fix matrix

| Observation | Action |
| --- | --- |
| Denied over HTTP/1.1 only, fine over HTTP/2 | Add the host to the bridge, or use Repeater's HTTP/2 mode |
| Denied with an old cookie, fine after a browser load | Re-mint cookies in a clean browser and replay within the token lifetime |
| Denied with a browser UA in Burp but fine in the browser | Keep `User-Agent` and `Sec-CH-UA` together; do not rewrite or strip either |
| Denied with a curl UA | Let the profile supply the UA; do not send a curl UA with browser TLS |
| Denied for every client and IP | Rotate egress, lower concurrency, honor `Retry-After`; this is not a TLS problem |
| Block page after a JS challenge | Execute the challenge in a real browser, then replay its cookies |
| `500` after a working `403` | Application/session issue; re-capture cookies, do not change the profile |
| **Bridged** stays at zero | Host mismatch or extension disabled; recheck **Hosts**, **Enable**, **Apply** |
| **Worker** is not ready | Reopen Burp or click **Set up and start worker**; release JARs do not need Python |

### 5. Stop conditions and escalation

- Run at most three controlled attempts per variable. More requests do not
  change a fingerprint decision and can worsen an IP or account score.
- A JavaScript challenge, a login/MFA gate, or an account-level block cannot
  be solved by TLS impersonation. Move to a browser-driven flow or ask the
  engagement owner for a new egress or test account.
- WebSockets, SSE, and tools that do not use Burp's request engine are not
  bridged; test them separately.
- Record the evidence before escalating; it is part of the finding, not
  troubleshooting noise.

### 6. Evidence template

```text
Target / engagement:
Request: method, URL
Status and edge reference:
Edge headers: Akamai-GRN / cf-ray / Server-Timing
Cookies: names only
Bridge config: profile, hosts, stripCookies
A/B result:
  browser direct:
  browser via Burp:
  Repeater HTTP/1.1:
  Repeater HTTP/2:
  bridge:
Conclusion and next action:
```

### 7. Do not

- Do not treat a `403` as a certificate problem; check the edge headers first.
- Do not strip challenge cookies without evidence; they are usually valid.
- Do not hand-edit the UA while leaving client hints unchanged.
- Do not brute-force a blocked IP with more fingerprint variants.
- Do not test outside the authorized scope.

## Limits and troubleshooting

| Symptom | What to check |
| --- | --- |
| No **Fingerprint Bridge** tab | Import the JAR as a **Java** extension in Burp 2026.3.3 or newer. Check **Extensions → Installed** for a load error. |
| **Worker** is not ready | Reopen Burp or click **Set up and start worker**. For a release JAR, Python is unnecessary. On macOS/Linux, confirm you downloaded the JAR for your CPU and allowed the bundled local executable to run. |
| **Bridged** stays at zero | Apply the settings, ensure the checkbox is on, and enter only the hostname (for example, `example.com`, without `https://` or a path). Confirm the request passes through Burp's HTTP stack. |
| The target still blocks | Try a different browser profile. Compare cookies and request headers with the browser. A TLS profile cannot execute JavaScript, change your IP or account reputation, or bypass every application rule. |
| `Access Denied` with `Reference #18...` or `errors.edgesuite.net` | An edge bot rule (for example Akamai Bot Manager) denied the request; this is not a certificate error. Confirm **Bridged** increases, keep browser UA/client hints intact, and retry with a fresh browser session. |
| A request fails under heavy load | The bridge accepts up to 32 in-flight requests, 16 MiB per request, and 32 MiB per response. Reduce concurrency or split large uploads. Failed requests are not silently retried. |

Akamai-style denials usually include `Akamai-GRN`, `Server-Timing: ak_p`,
`errors.edgesuite.net`, and `bm_s`/`bm_so`/`bm_sc` cookies. Bot tokens are
short-lived, so replaying an expired token fails over any transport. Load the
host in a clean browser first, then retry within the token lifetime. Burp can
emit different HTTP versions upstream; if one is denied, send the request over
HTTP/2 (Repeater) or through the bridge.

A browser challenge cookie may be tied to another client fingerprint. Strip
only the named cookies for hosts where you observed that mismatch. The
optional cookie list applies to all selected hosts. Burp 2026.3.3 uses a
compatibility relay, so history or Repeater may show its local connection
target and `X-Bridge-*` metadata; Burp 2026.7+ keeps the original request
visible. Test only targets you are authorized to assess.

## Credits

This project builds on the earlier MIT-licensed TLS Bypass prototype;
its copyright notice is retained in [LICENSE](LICENSE). Burp Suite and
the Montoya API are PortSwigger products.
