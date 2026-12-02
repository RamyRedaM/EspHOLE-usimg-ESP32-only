# EspHOLE S3-3.0: function-by-function audit

Firmware **S3-3.0**, Arduino-ESP32 4.0.0, ESP32-S3-WROOM-1 N8R2. Audit date: 2 December 2026.

This document covers three things:
1. how each finding of the S3-2.2 audit was fixed,
2. a review of **every function** in the new firmware (171 functions in 8 modules),
3. the issues found and fixed during this audit, the remaining limits, and the test evidence.

---

## 1. S3-2.2 findings and how S3-3.0 fixes them

| # | S3-2.2 finding | Fix in S3-3.0 | Where |
|---|---|---|---|
| 1 | DNS lost packets when the board was busy: one loop for DNS and web, a 6-packet socket queue (`LWIP_UDP_RECVMBOX_SIZE=6`), 64 pending slots. Caused "Dropped 698", 98 timeouts and 2.6 s answers. | DNS moved to **AsyncUDP** (32-packet queue) feeding a **48-packet pool** and a **dedicated DNS task** (core 0, priority 4). The web server runs in `loop()` on core 1 and can't delay DNS. **256** pending slots; when full, the oldest is given up instead of dropping new lookups. Drops are now counted at every stage. | `net_dns.cpp` |
| 2 | No DNS cache. | TTL-aware **cache** (2,048 answers, 160 KB ring in PSRAM). TTLs are aged when served. NXDOMAIN / NODATA cached max 120 s. SERVFAIL and truncated answers are never cached. | `core::DnsCache`, `net_dns.cpp` |
| 3 | 32-bit fingerprints: about 1 wrong block per 6,700 lookups. | **EHB2** format: 46-bit fingerprints (14 bucket bits implicit + 32 stored), **same 4 bytes per domain** + 64 KB index. Measured on the real lists: 0 false blocks in 2 million random lookups (old format: 154). | `core.cpp`, `blocklist.cpp` |
| 4 | IPv6 leak (router announces itself as IPv6 DNS). | EspHOLE listens on IPv6 too (`WiFi.enableIPv6`, dual-stack socket), shows its IPv6 addresses, README explains the router setting. | `wifi_ui.cpp`, `net_dns.cpp`, README |
| 5 | Bypasses, 3 test domains missed. | Default lists add **StevenBlack** (the 3 missed domains) and **HaGeZi DoH** (3,600 encrypted-DNS servers). Total about 313,000. | `config.h` |
| 6 | Weekly timer restarted with every reboot; "loaded 3d ago" showed boot time. | **NTP** time, last update saved in NVS, update at **4 AM local** (time zone from the browser), catch-up rule if missed by more than a day, uptime fallback without a clock. The dashboard shows the real list age and the next update. | `blocklist.cpp` `listTick`, `nextUpdateUtc` |
| 7 | Query log and device list readable by anyone on the Wi-Fi. | Login required for every page and API (`PUBLIC_DASHBOARD 0`). | `web.cpp` `viewOk` |
| 8 | CSRF: a malicious site could use the saved login. | Every POST needs the `X-EspHOLE` header (only our page can send it: cross-site needs CORS pre-flight, which we never allow) **or** a matching `Origin` / `Referer`. | `web.cpp` `csrfOk`, `core::sameOrigin` |
| 9 | Open resolver. | `LAN_ONLY`: private IPv4, link-local / ULA IPv6 and our own IPv6 /64 only; others counted as *refused*. | `core::isLanV4/V6`, `net_dns.cpp` |
| 10 | No way to allow / block from the dashboard. | **Your lists** (256 + 256, LittleFS), checked before the blocklist; Allow / Block buttons in the log and top lists. | `settings.cpp`, dashboard |
| 11 | No OTA. | **Firmware update** from the dashboard (`Update` library, second app partition). Rejects anything that is not an app image. | `web.cpp` `firmwareData` |
| 12 | Devices shown as IPs only. | Names from the router (PTR lookup to the gateway, once per device per hour) or your own names (saved). | `net_dns.cpp` `ptr*`, `settings.cpp` names |
| 13 | Wi-Fi "2 dBm", "List: idle", charts lost on restart. | `wifiRssi()` ignores invalid values; list status line; 24 h chart saved every 10 min and merged back after a restart. | `wifi_ui.cpp`, dashboard, `stats.cpp` |
| 14 | One 1,600-line file; `gen_blocklist.py` out of date. | 8 modules + `esphole.h` map; pure logic in `core.cpp` with host unit tests; `gen_blocklist.py` reads the sources from `config.h` and writes **byte-identical** EHB2 files. | all |

---

## 2. Threads and the lock

| Thread | Runs | Touches |
|---|---|---|
| `async_udp` (core task) | `enqueue()` only | packet pool + queues (FreeRTOS, thread-safe), `poolDrops` (atomic) |
| `dns` (ours, core 0, prio 4) | `dnsTask()` | list lookups, cache, pending table, stats, names, under the **Lock** |
| `listdl` (ours, core 0, prio 1) | `downloadTask()` | the PSRAM list area **only while the DNS task is in file mode**, the temp file, `dlStatus` (under the Lock) |
| `loop()` (core 1) | web, Wi-Fi, LED, button, schedule | the Lock for every read / change of shared state |

The Lock is one FreeRTOS **recursive** mutex (`settings.cpp`). Rule: keep it short. Every operation that takes seconds (writing the 1.3 MB list file, downloading) runs **without** it. This is safe because only `loop()` ever changes the list state, and the DNS task only reads the PSRAM list.

---

## 3. Function-by-function review

Legend for **Result**: **OK** = reviewed, no issue. **Fixed (Fn)** = an issue found in this audit and fixed (section 4). **Limit (Ln)** = known limit, accepted (section 5). **Tested** = covered by the host unit tests.

### 3.1 `core.cpp` (pure logic, no Arduino)

| Function | What it does | Checks made | Result |
|---|---|---|---|
| `fnv1a32` | FNV-1a 32-bit hash (EHB1 lists, top-list keys) | Published test vector `"a" = 0xe40c292c` | OK, Tested |
| `fnv1a64` | FNV-1a 64-bit hash | Published vector `"a" = 0xaf63dc4c8601ec8c` | OK, Tested |
| `fmix64` | MurmurHash3 finalizer, spreads FNV bits evenly | Constants match MurmurHash3; matches the Python tool | OK, Tested |
| `domainKey` (inline) | 46-bit key = `fmix64(fnv1a64) >> 18` | Key < 2^46, bucket < 16,384 | OK, Tested |
| `listHasKey` | Binary search inside the key's bucket | Bounds: bucket < 16,384, `hi <= count`, `lo <= hi` | OK, Tested |
| `listHasHash32` | Binary search over a whole EHB1 list | Empty list, bounds | OK, Tested |
| `ehb2Validate` | Checks index[0]=0, index[last]=count, monotonic index, strictly sorted buckets | Corrupt index / unsorted bucket rejected | OK, Tested |
| `Builder::init` | Clears index, fill and raw counters | Sizes match the declared arrays | OK |
| `Builder::count` | Pass 1: counts per bucket | Saturates below the overflow bit | OK, Tested |
| `Builder::beginPlace` | Splits the space by pass-1 counts (scaled if the raw total > cap) | Sum of capacities never exceeds cap | OK, Tested |
| `Builder::compactBucket` | Sort + de-duplicate one bucket | `std::sort` on a small range | OK, Tested |
| `Builder::place` | Pass 2: stores the low 32 bits; compacts a full bucket before giving up | Duplicates no longer counted as lost | **Fixed (F2)**, Tested |
| `Builder::finish` | Final sort / dedupe / compaction, rewrites the index | In place: writes only at or below the read position; reads `index[b]` before rewriting it | OK, Tested |
| `Builder::needsRetry` | True if domains were lost although space was left | Only one retry | **Fixed (F1)** |
| `Builder::beginRetry` | Exact space for buckets that fitted, rest shared by the ones that overflowed | Capacities clamped to cap; overflow bits cleared | **Fixed (F1)**, Tested |
| `domainMatch` | Name equals domain, or is a subdomain of it | `badexample.com` does not match `example.com` | OK, Tested |
| `validDomain` | Characters, dots, label ≤ 63, length ≤ 253, at least one letter, skip list | IPs, `localhost`, double dots, spaces rejected | OK, Tested |
| `normalizeDomain` | Lower-case, strip trailing dots, validate | In place, returns 0 if invalid | OK, Tested |
| `looksLikeIp` | Token is an IPv4 / IPv6 address (hosts file first column) | Hex letters a-f accepted for IPv6 | OK, Tested |
| `parseListLine` | Hosts, plain and `||domain^` lines | Comments, `!`, `[...]`, `$` options, max 8 tokens; same output as the Python tool on 341,272 raw entries | OK, Tested |
| `parseQuestion` | Reads the one question, lower-cases, no compression allowed | Truncated packets, label overflow, 255-byte name buffer; fuzzed 300,000 times | OK, Tested |
| `buildBlocked` | 0.0.0.0 (A), :: (AAAA) or empty NOERROR (other types), TTL 300 | Keeps ID, opcode and RD; output bound checked | OK, Tested |
| `buildQuery` | Minimal query for PTR lookups | Label length 1 to 63, buffer bound | OK, Tested |
| `skipName` | Skips a possibly compressed name | 128-step guard, pointer bounds | OK, Tested (fuzz) |
| `readName` | Reads a compressed name as text | 16-jump limit (self-pointing loop test), bounds | OK, Tested |
| `walkRRs` (template) | Iterates resource records safely | `rdlen` bounds before every callback | OK, Tested (fuzz) |
| `skipQuestions` | Skips the question section | Bounds | OK, Tested |
| `cacheTtl` | How long an answer may be cached | Not a response / TC / SERVFAIL / REFUSED → 0; NXDOMAIN and NODATA use SOA TTL, capped; positive capped at 3,600; OPT ignored | OK, Tested |
| `ageTtls` | Lowers every TTL by the time spent in the cache | Never below 0, OPT flags untouched | OK, Tested |
| `firstPtrName` | First PTR answer (device names) | NOERROR only, uses `readName` | OK, Tested |
| `reverseName` | `85.1.168.192.in-addr.arpa` | Byte order | OK, Tested |
| `DnsCache::init` / `flush` | Set up / clear | Slot count must be a power of two (2,048) | OK, Tested |
| `DnsCache::alive` | Fresh (TTL) and not yet overwritten in the ring | `millis()` wrap-around tested | OK, Tested |
| `DnsCache::put` | 2-way slots, ring buffer, evicts the one expiring first | Size limits (1,232 bytes, ring/4), TTL cap 24 h | OK, Tested |
| `DnsCache::get` | Copy + age TTLs; ID is set by the caller | qtype must match; expired / overwritten / other type return 0 | OK, Tested |
| `DnsCache::entries` | Count of live answers (dashboard) | Read-only | OK |
| `isLanV4` | RFC 1918, loopback, link-local, CGNAT | 172.31 in, 172.32 out | OK, Tested |
| `isLanV6` | fe80::/10, fc00::/7, ::1, our /64 | Global address outside our prefix rejected | OK, Tested |
| `startsWithNoCase` | Helper for `sameOrigin` | | OK |
| `sameOrigin` | CSRF check of Origin / Referer against Host | `http://192.168.1.53.evil.com`, `null`, `...530/` rejected | OK, Tested |

### 3.2 `net_dns.cpp` (DNS server)

| Function | What it does | Thread / lock | Checks made | Result |
|---|---|---|---|---|
| `enqueue` | Copies a packet into a free pool slot and queues it | async_udp, no lock | Never blocks (timeouts 0); oversized packets are dropped, not cut; drops counted atomically | **Fixed (F10)** |
| `isLan` | IPAddress → `core::isLanV4/V6` | DNS task, Lock | `IPAddress[]` returns the right bytes for v4 and v6 (checked in the core source) | OK |
| `ptrRequest` | Queues a name lookup for a new IPv4 device | DNS task, Lock | Max once per device per hour; queue of 8; skips known names | OK |
| `ptrTick` | Sends one PTR query to the router at a time, 3 s timeout | DNS task, Lock | Random ID; no gateway = nothing sent | OK |
| `ptrAnswer` | Stores the router's name for the device | DNS task, Lock | Only from the gateway, matching ID | OK |
| `newQueryId` | Random 16-bit ID not used by another pending query | DNS task, Lock | 8 tries, then random | OK |
| `forward` | Pending slot (or oldest), new ID, send to the current upstream | DNS task, Lock | Evicted counted; wrap-safe age compare | OK |
| `handleClient` | LAN check → parse → your lists / blocklist → cache → forward | DNS task, Lock | Responses ignored; unusual queries forwarded raw; pause respected; blocked answers never cached | OK |
| `handleUpstream` | Matches the answer to its pending query, relays, caches | DNS task, Lock | Port 53, QR bit, sender = the upstream that was asked, **question must match** (anti-spoofing); SERVFAIL counted | OK |
| `sweep` | Timeouts after 2.5 s, failover after 3 timeouts, back to Cloudflare after 10 min | DNS task, Lock | Only timeouts of the current upstream count | OK |
| `refreshNet` | Gateway and IPv6 /64, every minute | DNS task, takes the Lock | WiFi calls are made before taking the Lock | OK |
| `dnsTask` | Main DNS loop: packet → handle → return slot; sweep every 100 ms | DNS task | Slot always returned to the free queue | OK |
| `dnsStart` | Pool (PSRAM), pending table, queues, cache, sockets, task | loop, once | Runs without the cache if memory is short; placement-new for IPAddress members | OK |
| `dnsRunning`, `dnsCacheFlush` | Status / clear cache (keeps hit counters) | loop, Lock | | OK |
| `dnsJson` | Cache, drops, in-flight, upstream for the dashboard | loop, Lock held by caller | | OK |

### 3.3 `blocklist.cpp` (list, download, schedule, upload)

| Function | What it does | Thread / lock | Checks made | Result |
|---|---|---|---|---|
| `setDl` | Status text for the dashboard | any, takes the Lock | Bounded copy | OK |
| `closeList` | Forget the current list, close the file | loop, Lock | | OK |
| `readHeader` | EHB1 / EHB2 header + exact file size | caller | Bucket bits must be 14; size must match exactly | OK |
| `loadFromFile` | Loads the list into the PSRAM area (or flash mode if too big) | loop, Lock | EHB2 validated with `ehb2Validate`; EHB1 sort order checked | OK, Limit (L5) |
| `writeListFile` | Writes the PSRAM list as EHB2 / EHB1 | loop, **without** the Lock when slow | Partial files removed on error | **Fixed (F11)** |
| `fsFree` | Free LittleFS bytes | any | | OK |
| `listInit` | Reserves the PSRAM area (falls back in 20,000 steps), cleans temp files, loads | setup | Called once, right after LittleFS mounts | OK |
| `fileU32`, `hasKey`, `hasHash32` | Lookups in PSRAM or directly in the flash file | DNS task, Lock | File mode reads the bucket bounds from the index (5 to 6 reads per lookup) | OK |
| `listContains` | Tests the name and its parent domains (not the bare TLD) | DNS task / web, Lock | Same walk for EHB1 and EHB2 | OK |
| `blockDecision` | Your allow → your block → built-in allowlist → blocklist | DNS task / web, Lock | Order documented | OK |
| `onDomain` | Builder callback: built-in allowlist, then count or place | listdl | Same filter as `build_ehb2` and the Python tool | OK |
| `fetchSource` | HTTPS stream, line by line (511 chars), 15 s stall timeout | listdl | Content-Length enforced: cut downloads fail the update | OK, Limit (L3) |
| `finishTask` | Ends the task with an error | listdl | | OK |
| `runPass` | All sources for one pass; any failure stops the update | listdl | | OK |
| `downloadTask` | Pass 1 count, pass 2 place, optional pass 3, safety check, save temp file | listdl | fill / raw arrays freed on every path; safety check against the previous size | **Fixed (F1)**, OK |
| `flashCopyMatches` | Does the flash file match the PSRAM list? | loop | | OK |
| `listStartUpdate` | Makes sure a flash copy exists (outside the Lock), switches DNS to flash mode, starts the task | loop | Refused while uploading or already busy | **Fixed (F5, F11)** |
| `finishDownload` | Applies the result: fast switch under the Lock, slow file write after | loop | Failed / refused → old list reloaded; timestamp saved (or kept until the clock is known) | **Fixed (F11, F12, F15)** |
| `nextUpdateUtc` | Next 4 AM local after the interval | loop | 64-bit math, time zone from the browser | OK |
| `listTick` | First download, EHB1 conversion, schedule, catch-up, retries | loop | Retry gaps (10 min / 1 h); never converts an uploaded list | OK |
| `listStatusJson` | List fields for the dashboard | loop, Lock held | | OK |
| `listUploadBegin` | Makes room (flash copy removed, PSRAM copy keeps blocking), opens the temp file | loop, Lock | Refused during a download; restores the flash copy if the temp file can't be opened | **Fixed (F5)** |
| `listUploadWrite` | Appends a chunk | loop | Write errors reported | OK |
| `validateUpload` | Streams the whole file: header, size, index, sort order per bucket | loop, no Lock (reads the temp file only) | Same rules as `ehb2Validate`; 64 KB index in PSRAM, freed | OK |
| `listUploadEnd` | Valid → replace and load; invalid → delete and put the flash copy back | loop, Lock | Automatic update switched off, source saved | **Fixed (F15)** |

### 3.4 `stats.cpp` (counters, charts, top lists, log)

| Function | What it does | Thread / lock | Checks made | Result |
|---|---|---|---|---|
| `uptimeSec`, `statsInit` | 64-bit uptime (no 49-day wrap) | any | | OK |
| `statsAdvance` | Rolls the 1-minute / 5-minute rings forward, clears skipped buckets | Lock | Large gaps clear the whole ring | OK, Tested (S3-2.2) |
| `cleanName` | Keeps only `a-z 0-9 . - _` for display | Lock | Prevents HTML / JSON injection from odd names | OK |
| `topAdd` | Space-saving top list (128 entries) | Lock | | OK, Limit (L8) |
| `clientAdd` | Device table (32), replaces the least recently seen | Lock | | OK |
| `statQuery` | Counts one query (action, user flag, type, device, top list, log) | DNS task, Lock | PTR lookups not added to the top lists | OK |
| `statAnswer` | Answered count, moving average and maximum latency | DNS task, Lock | | OK |
| `statsReset` | Clears everything, including the lifetime totals and the saved chart | loop | | OK |
| `jsonU64`, `statsJson`, `topJson`, `detailsJson` | Dashboard JSON | loop, Lock held | Names escaped with `jsonEscapeTo` | OK |
| `historySave` | Writes the 24 h chart with its UTC slot | loop | Never before the old file was merged | **Fixed (F4)** |
| `historyRestore` | Merges the saved chart, shifted by the time that passed | loop, once after NTP | Slot math with modular arithmetic; data older than 24 h ignored | **Fixed (F3)** |

### 3.5 `settings.cpp` (settings, lists, names, lock)

| Function | What it does | Thread / lock | Checks made | Result |
|---|---|---|---|---|
| `lockInit`, `Lock::Lock`, `Lock::~Lock` | Recursive mutex (RAII) | all | Created before any task starts | OK |
| `loadSettings`, `saveSettings`, `saveAutoUpdate`, `saveTz`, `saveLastUpdate`, `saveListSource`, `forgetWifi` | NVS read / write | loop | Defaults for every key | OK, **Fixed (F15)** |
| `loadLifetime`, `saveLifetime` | "Since install" totals | loop | Values read under the Lock, NVS written outside it | OK |
| `userLoadOne`, `userSaveOne` | Your lists ↔ LittleFS | loop, Lock | Every line normalized and validated on load | OK |
| `userListsLoad` | Allocates the buffers in PSRAM, loads both lists | setup | Out of memory handled | **Fixed (F9)** |
| `userFind`, `userListMatch` | Lookup (allow first) | DNS task, Lock | Null buffers = empty lists | OK |
| `userListEdit` | Add / remove; a domain moves between lists | loop (web), Lock | Validated, length < 64, 256 max | OK |
| `userListsJson`, `userListCount` | Dashboard | Lock held | Escaped | OK |
| `nameSlot`, `cleanLabel`, `namesSave`, `namesLoad`, `nameFor`, `nameKnown`, `nameSetUser`, `nameSetAuto` | Device names (64): yours win over router names; only yours are saved | Lock | Labels cleaned; empty name = forget; full table drops an automatic name first | OK, **Fixed (F6)** |

### 3.6 `web.cpp` (dashboard, API, uploads, OTA)

| Function | What it does | Checks made | Result |
|---|---|---|---|
| `htmlEscape`, `jsonEscapeTo` | Escaping for HTML and JSON (`<` as `<`, control characters) | Used for every user-controlled string (SSID, names, domains) | OK |
| `authed`, `viewOk`, `adminOk` | Basic auth, view rule, auth + CSRF | Every route goes through one of them | OK, Limit (L4) |
| `sameSite`, `csrfOk` | `X-EspHOLE` header or same Origin / Referer | Uses `core::sameOrigin` (tested) | OK |
| `sendJson`, `pageHead` | Helpers (`Cache-Control: no-store`) | | OK |
| `scanNetworks`, `wifiForm` | Wi-Fi page with scan results | SSIDs escaped | OK |
| `handleSave` | Validates SSID, IPv4, password length, saves, restarts | Totals and chart saved before the restart | OK |
| `handleStats`, `handleDetails` | JSON for the dashboard | The Lock is held only while copying state into the string | OK |
| `handleCheck` | Domain test with the reason | Length and validity checked | OK |
| `handleListEdit`, `handleName` | Your lists / device names | Parameters whitelisted | OK |
| `blocklistUploadData`, `blocklistUploadDone` | Streamed upload with auth + CSRF at the first chunk | Write error stops and restores | OK |
| `firmwareData`, `firmwareDone` | OTA: first chunk must be an app image (`0xE9` + app magic `0xABCD5432` at byte 32) | Verified on the real files: the app image passes, the full 0x0 image is refused | OK |
| `webStartNormal`, `webStartPortal`, `webTick` | Routes | Portal: CSRF on `/save`, captive redirects | OK, Limit (L4) |

### 3.7 `wifi_ui.cpp` and `main.cpp`

| Function | What it does | Checks made | Result |
|---|---|---|---|
| `timeSynced`, `utcNow`, `startNtp` | NTP via 3 servers; "synced" = after Nov 2023 | | OK |
| `wifiRssi` | Last valid RSSI (ignores ≥ 0 and -127) | | OK (finding 13) |
| `wifiConnect` | IPv6 on, fixed IP (learned once from DHCP), mDNS, NTP | | OK |
| `wifiStartSetup`, `wifiTick` | Setup network + captive DNS; reconnect every 15 s | | OK |
| `setRgb`, `ledTick` | LED states; only writes when the colour changes | Wrap-safe red-flash timer | OK |
| `buttonTick` | Debounce, pause, 5 s forget Wi-Fi (saves totals first) | | OK |
| `setup` | LittleFS → **PSRAM list area first** → settings → lists → names → stats → Wi-Fi → DNS → web | Order prevents PSRAM fragmentation | OK |
| `loop` | Web, Wi-Fi, schedule, button, LED; chart restore after NTP, chart save every 10 min, totals every 30 min | | OK |

### 3.8 Tools and dashboard

| Item | Checks made | Result |
|---|---|---|
| `tools/gen_blocklist.py` | Reads sources and allowlist from `config.h`; parser mirrors `core::parseListLine` (511-character lines, latin-1 bytes); output **byte-identical** to the board's builder (SHA-256 `5ccf2c8a...`) | OK, Tested |
| `tools/embed_dashboard.py` | Refuses input that contains a raw-string delimiter | OK |
| `tests/build_ehb2.cpp` | Reference builder using the firmware's code and `config.h` | OK |
| Dashboard | No JavaScript errors in desktop and phone renders; all strings escaped with `esc` / `jsq`; every POST sends `X-EspHOLE` | **Fixed (F13, F14)** |

---

## 4. Issues found and fixed during this audit

| # | Issue | How it was found | Fix |
|---|---|---|---|
| F1 | Builder lost unique domains when the raw lists had many duplicates and went over the limit (synthetic: 4,403 of 60,000 lost; the real default lists also go over: 341,272 raw). | Host test | Pass-3 refinement (`needsRetry` / `beginRetry`): **0 lost** on both. |
| F2 | "Lost" count included duplicates. | Host test | Duplicate check with `binary_search` before counting a loss. |
| F3 | Chart restore used unsigned modular math that underflows, and skipped buckets older than the uptime. | Code review | `(cur5m % 288 + 288 - age) % 288`. |
| F4 | The chart could be saved (empty) before the old file was merged, losing it. | Code review | `histRestored` guard. |
| F5 | A scheduled list update could start during a blocklist upload. | Code review | `uploading` flag checked by `listStartUpdate`. |
| F6 | `NAME_MAX` clashed with a system macro. | Compiler | Renamed. |
| F7 | Possible `snprintf` truncation of status messages. | Compiler `-Wall` | Bigger buffers, `%.100s`. |
| F8 | `volatile` counter incremented from two tasks (not atomic, deprecated). | Compiler | `__atomic_*` operations. |
| F9 | Internal RAM use went to 123 KB of static data. | Build report | Your lists moved to PSRAM: **90 KB** static, 237 KB left. |
| F10 | Upstream packets larger than 1,500 bytes would have been cut and passed on broken. | Code review | Dropped and counted instead. |
| F11 | Writing the 1.3 MB list file held the Lock for 2 to 4 s (DNS paused). | Code review | Slow writes done without the Lock (safe: single writer). |
| F12 | The DNS cache was cleared after every list update (not needed: blocking is decided before the cache). | Code review | Removed. |
| F13 | Favicon request gave a 404 on every page load. | Browser console | Inline empty icon. |
| F14 | Query log unreadable on phones. | Phone render | Type and result columns hidden on small screens; the domain is coloured by result. |
| F15 | "Your upload" was forgotten after a restart, so the list could be converted or labelled wrongly. | Code review | Saved in NVS (`fromup`). |

---

## 5. Known limits (accepted)

| # | Limit | Why it is accepted / what to do |
|---|---|---|
| L1 | **Not tested on a real board.** Wi-Fi, AsyncUDP, IPv6, NTP and OTA can only be proven on hardware. The emulator was not available. | Everything that can run on a PC was tested. Report problems with the serial log. |
| L2 | No DNS over TCP. Answers with the TC bit can't be retried over TCP to EspHOLE. | Rare at home (very large answers). Same as all earlier versions. |
| L3 | Blocklist downloads don't check the HTTPS certificate. | Public data, nothing secret sent. The safety check catches lists that shrink a lot. |
| L4 | Login is HTTP Basic over plain HTTP. With `PUBLIC_DASHBOARD 1`, the time-zone POST asks for the login. | No HTTPS on the ESP32. Use at home only. Keep `PUBLIC_DASHBOARD 0`. |
| L5 | On a failed update or an upload, reloading the list takes the Lock for about 1 s. | Rare; DNS packets wait in the pool (48 + 32), they are not lost. |
| L6 | Upstream local port is random per boot, not per query. | Answers also need the right server, a random 16-bit ID and the exact question. Port rotation was left out because closing an AsyncUDP socket while packets are queued is racy. |
| L7 | The default lists slightly exceed the limit before de-duplication (341,272 raw), so updates use 3 passes (about 18 MB per week). | Unique domains (313,097) fit. Removing StevenBlack would allow 2 passes. |
| L8 | Top lists use a 32-bit name hash: two names with the same hash would share a counter. | Display only; about 1 in 30 million pairs. |
| L9 | An old EHB1 list bigger than 340,000 (e.g. the earlier 347,869-domain upload) is served from flash (slower) and can't be uploaded again. | Rebuild it with the new `gen_blocklist.py`. |
| L10 | PSRAM headroom is about 300 KB (170 KB during a download). | Enough for the current features. Lower `CACHE_RING_KB` or `LIST_CAP` if you add more. |

---

## 6. Evidence

| Check | Result |
|---|---|
| Build, Arduino-ESP32 4.0.0, `-Wall` | **0 warnings, 0 errors.** App 1,292,578 bytes (38%); static RAM 90,204 bytes (27%). |
| Host unit tests (`make -C tests`), ASan + UBSan | **77 checks, 0 failures**, 300,000 fuzz rounds. |
| Builder on the 5 real default lists | 341,272 raw → **313,097 unique, all stored, all found**. |
| False blocks, 2 million random names | **0** with EHB2, **154** with the old EHB1. |
| Python tool vs board builder | **Byte-identical** (same SHA-256). |
| OTA image check on the real files | App image accepted; full 0x0 image refused. |
| Dashboard render (desktop, phone) | No JavaScript errors; layout checked. |
