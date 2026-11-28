// ============================================================================
//  ESPHole for ESP32 : a network-wide DNS ad blocker (Pi-hole style)
//
//  * Answers DNS on UDP port 53.
//  * Blocked domains get 0.0.0.0 (A) or :: (AAAA) straight back.
//  * Everything else is forwarded to an upstream resolver and relayed back.
//  * Blocklist = sorted 32-bit FNV-1a hashes in LittleFS (/blocklist.bin),
//    built by gen_blocklist.py. Loaded into RAM/PSRAM when it fits,
//    otherwise searched directly in flash.
//  * Web dashboard on port 80.
//  * ZERO-SOLDER S3 EDITION: no external parts. Status on the onboard RGB
//    LED (GPIO48), pause/resume on the onboard BOOT button (GPIO0).
//
//  Board : YD-ESP32-S3 / ESP32-S3-DevKitC-1 clone, ESP32-S3-WROOM-1 N8R2
//          (8 MB flash, 2 MB quad PSRAM)
//  Core  : Arduino-ESP32 2.x or 3.x
//  Libs  : none beyond the ESP32 core
//
//  RGB LED meaning
//    blue blinking   : connecting to Wi-Fi
//    green (dim)     : running, blocking active
//    amber (dim)     : blocking paused
//    red flash       : a query was just blocked
//    purple blinking : no blocklist loaded (upload one from the dashboard)
// ============================================================================
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <LittleFS.h>
#include "config.h"

#if !defined(CONFIG_IDF_TARGET_ESP32S3)
  #warning "This edition targets the ESP32-S3. Select Tools > Board > ESP32S3 Dev Module."
#endif

// rgbLedWrite() is the 3.x name, neopixelWrite() the 2.x name
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
  #define RGB_WRITE(pin, r, g, b) rgbLedWrite(pin, r, g, b)
#else
  #define RGB_WRITE(pin, r, g, b) neopixelWrite(pin, r, g, b)
#endif

// ------------------------------------------------------------ Constants ----
static const uint16_t DNS_PORT            = 53;
static const uint16_t UPSTREAM_LOCAL_PORT = 53053;
static const size_t   PKT_MAX             = 4096;
static const int      PENDING_SLOTS       = 64;
static const uint32_t PENDING_TIMEOUT_MS  = 2500;
static const int      RECENT_N            = 20;
static const char*    LIST_PATH           = "/blocklist.bin";

// --------------------------------------------------------------- Globals ----
WiFiUDP   dnsUdp;      // clients  <-> ESPHole
WiFiUDP   upUdp;       // ESPHole  <-> upstream resolver
WebServer web(80);

static uint8_t pkt[PKT_MAX];

IPAddress upstreams[2] = { IPAddress(UPSTREAM_DNS_1), IPAddress(UPSTREAM_DNS_2) };
uint8_t   upIdx = 0;
uint8_t   consecutiveTimeouts = 0;

struct Pending {
  bool      used;
  uint16_t  origId;
  uint16_t  newId;
  IPAddress ip;
  uint16_t  port;
  uint32_t  t;
};
Pending pend[PENDING_SLOTS];

struct Stats {
  uint32_t queries, blocked, forwarded, answered, timeouts, dropped, malformed;
} st = {};

bool     paused = false;
char     recent[RECENT_N][64];
uint8_t  recentHead = 0, recentCount = 0;

// Blocklist storage
uint32_t* hashes    = nullptr;
uint32_t  hashCount = 0;
bool      fileMode  = false;   // true = binary search in flash
bool      inPsram   = false;
File      listFile;

// UI state
uint32_t blockLedUntil = 0;
bool     btnRaw = HIGH, btnStable = HIGH;
uint32_t btnChangedAt = 0;
uint32_t wifiLostAt = 0;

// =========================================================== Utilities ====
static uint32_t fnv1a(const char* s, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 16777619u; }
  return h;
}

// true if name == d or name is a subdomain of d
static bool domainMatch(const char* name, const char* d) {
  size_t n = strlen(name), m = strlen(d);
  if (m == 0 || m > n) return false;
  if (strcmp(name + (n - m), d) != 0) return false;
  return n == m || name[n - m - 1] == '.';
}

static void addRecent(const char* name) {
  char* dst = recent[recentHead];
  size_t i = 0;
  for (; name[i] && i < 63; i++) {
    char c = name[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
    dst[i] = ok ? c : '?';       // keeps the JSON output safe
  }
  dst[i] = 0;
  recentHead = (recentHead + 1) % RECENT_N;
  if (recentCount < RECENT_N) recentCount++;
}

// ========================================================== Blocklist =====
static void freeList() {
  if (hashes) { free(hashes); hashes = nullptr; }
  if (listFile) listFile.close();
  hashCount = 0; fileMode = false; inPsram = false;
}

static bool loadBlocklist() {
  freeList();
  File f = LittleFS.open(LIST_PATH, "r");
  if (!f) { Serial.println("[list] no /blocklist.bin, nothing will be blocked"); return false; }

  uint8_t hdr[8];
  if (f.read(hdr, 8) != 8 || memcmp(hdr, "EHB1", 4) != 0) {
    Serial.println("[list] bad header"); f.close(); return false;
  }
  uint32_t n; memcpy(&n, hdr + 4, 4);
  if ((size_t)f.size() != 8 + (size_t)n * 4) {
    Serial.println("[list] size mismatch"); f.close(); return false;
  }

  size_t bytes = (size_t)n * 4;
  void* p = nullptr;
  if (psramFound()) { p = ps_malloc(bytes); inPsram = (p != nullptr); }
  if (!p && ESP.getMaxAllocHeap() > bytes + 40000) p = malloc(bytes);   // keep 40 KB spare

  if (p) {
    if (f.read((uint8_t*)p, bytes) != bytes) { free(p); f.close(); Serial.println("[list] read error"); return false; }
    f.close();
    hashes = (uint32_t*)p;
    fileMode = false;
  } else {
    listFile = f;            // too big for RAM: search it in flash
    fileMode = true;
  }
  hashCount = n;
  Serial.printf("[list] %lu domains loaded (%s)\n", (unsigned long)n,
                fileMode ? "flash" : (inPsram ? "PSRAM" : "RAM"));
  return true;
}

static bool hashInList(uint32_t h) {
  uint32_t lo = 0, hi = hashCount;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    uint32_t v;
    if (fileMode) {
      if (!listFile.seek(8 + (size_t)mid * 4) || listFile.read((uint8_t*)&v, 4) != 4) return false;
    } else {
      v = hashes[mid];
    }
    if (v == h) return true;
    if (v < h) lo = mid + 1; else hi = mid;
  }
  return false;
}

// Lookup ignoring pause state (also used by the web "test a domain" box)
static bool inBlocklist(const char* name) {
  if (hashCount == 0 || !*name) return false;
  for (size_t i = 0; i < sizeof(ALLOWLIST) / sizeof(ALLOWLIST[0]); i++)
    if (domainMatch(name, ALLOWLIST[i])) return false;

  const char* p = name;
  const size_t total = strlen(name);
  while (true) {
    if (hashInList(fnv1a(p, total - (size_t)(p - name)))) return true;
    if (!BLOCK_SUBDOMAINS) return false;
    const char* dot = strchr(p, '.');
    if (!dot) return false;
    p = dot + 1;
    if (!strchr(p, '.')) return false;      // never test a bare TLD like "com"
  }
}

static bool isBlocked(const char* name) {
  return !paused && inBlocklist(name);
}

// ========================================================= DNS engine =====
// Parses the single question. Writes the lower-case dotted name.
// Returns the offset just past the question, or 0 if malformed.
static size_t parseQuestion(const uint8_t* p, size_t len, char* name, size_t nameMax, uint16_t& qtype) {
  size_t i = 12, o = 0;
  while (true) {
    if (i >= len) return 0;
    uint8_t l = p[i++];
    if (l == 0) break;
    if (l & 0xC0) return 0;                 // no compression expected in a query
    if (i + l > len) return 0;
    if (o != 0) { if (o + 1 >= nameMax) return 0; name[o++] = '.'; }
    if (o + l >= nameMax) return 0;
    for (uint8_t k = 0; k < l; k++) {
      char c = (char)p[i + k];
      if (c >= 'A' && c <= 'Z') c += 32;
      name[o++] = c;
    }
    i += l;
  }
  name[o] = 0;
  if (i + 4 > len) return 0;
  qtype = ((uint16_t)p[i] << 8) | p[i + 1];
  return i + 4;
}

static void sendBlocked(const IPAddress& ip, uint16_t port, size_t qend, uint16_t qtype) {
  static uint8_t out[320];
  if (qend + 28 > sizeof(out)) return;
  memcpy(out, pkt, qend);                   // header + question

  out[2] = 0x80 | (pkt[2] & 0x79);          // QR=1, keep opcode + RD
  out[3] = 0x80;                            // RA=1, RCODE=0 (NOERROR)
  const bool isA = (qtype == 1), isAAAA = (qtype == 28);
  out[4] = 0; out[5] = 1;                   // QDCOUNT
  out[6] = 0; out[7] = (isA || isAAAA) ? 1 : 0;   // ANCOUNT
  out[8] = out[9] = out[10] = out[11] = 0;  // NSCOUNT, ARCOUNT

  size_t o = qend;
  if (isA || isAAAA) {
    out[o++] = 0xC0; out[o++] = 0x0C;       // pointer to the question name
    out[o++] = 0;    out[o++] = (uint8_t)qtype;
    out[o++] = 0;    out[o++] = 1;          // class IN
    uint32_t ttl = BLOCK_TTL;
    out[o++] = ttl >> 24; out[o++] = ttl >> 16; out[o++] = ttl >> 8; out[o++] = ttl;
    uint8_t rdlen = isA ? 4 : 16;
    out[o++] = 0; out[o++] = rdlen;
    memset(out + o, 0, rdlen); o += rdlen;  // 0.0.0.0 or ::
  }
  dnsUdp.beginPacket(ip, port);
  dnsUdp.write(out, o);
  dnsUdp.endPacket();
}

static void forwardUpstream(const IPAddress& ip, uint16_t port, size_t len) {
  int slot = -1;
  for (int i = 0; i < PENDING_SLOTS; i++) if (!pend[i].used) { slot = i; break; }
  if (slot < 0) { st.dropped++; return; }

  Pending& p = pend[slot];
  p.used   = true;
  p.origId = ((uint16_t)pkt[0] << 8) | pkt[1];
  p.newId  = (uint16_t)esp_random();        // random ID resists spoofing
  p.ip     = ip;
  p.port   = port;
  p.t      = millis();

  pkt[0] = p.newId >> 8; pkt[1] = p.newId & 0xFF;
  upUdp.beginPacket(upstreams[upIdx], 53);
  upUdp.write(pkt, len);
  upUdp.endPacket();
  st.forwarded++;
}

static bool handleClientPacket() {
  int sz = dnsUdp.parsePacket();
  if (sz <= 0) return false;
  IPAddress rip = dnsUdp.remoteIP();
  uint16_t  rport = dnsUdp.remotePort();
  int len = dnsUdp.read(pkt, PKT_MAX);
  if (len < 12) { st.malformed++; return true; }
  if (pkt[2] & 0x80) return true;           // a response, ignore

  st.queries++;
  uint8_t  opcode = (pkt[2] >> 3) & 0x0F;
  uint16_t qd     = ((uint16_t)pkt[4] << 8) | pkt[5];

  char name[256]; uint16_t qtype = 0; size_t qend = 0;
  if (opcode == 0 && qd == 1) qend = parseQuestion(pkt, len, name, sizeof(name), qtype);
  if (opcode == 0 && qd == 1 && qend == 0) st.malformed++;

  if (qend && isBlocked(name)) {
    sendBlocked(rip, rport, qend, qtype);
    st.blocked++;
    addRecent(name);
    blockLedUntil = millis() + 80;
    return true;
  }
  forwardUpstream(rip, rport, (size_t)len);
  return true;
}

static bool handleUpstreamPacket() {
  int sz = upUdp.parsePacket();
  if (sz <= 0) return false;
  IPAddress src = upUdp.remoteIP();
  int len = upUdp.read(pkt, PKT_MAX);
  if (len < 12) return true;
  if (src != upstreams[0] && src != upstreams[1]) return true;   // not our resolver

  uint16_t id = ((uint16_t)pkt[0] << 8) | pkt[1];
  for (int i = 0; i < PENDING_SLOTS; i++) {
    Pending& p = pend[i];
    if (p.used && p.newId == id) {
      pkt[0] = p.origId >> 8; pkt[1] = p.origId & 0xFF;
      dnsUdp.beginPacket(p.ip, p.port);
      dnsUdp.write(pkt, len);
      dnsUdp.endPacket();
      p.used = false;
      st.answered++;
      consecutiveTimeouts = 0;
      break;
    }
  }
  return true;
}

static void sweepTimeouts() {
  uint32_t now = millis();
  for (int i = 0; i < PENDING_SLOTS; i++) {
    if (pend[i].used && now - pend[i].t > PENDING_TIMEOUT_MS) {
      pend[i].used = false;
      st.timeouts++;
      if (++consecutiveTimeouts >= 3) {
        upIdx ^= 1;
        consecutiveTimeouts = 0;
        Serial.printf("[dns] switching upstream to %s\n", upstreams[upIdx].toString().c_str());
      }
    }
  }
}

// ========================================================== Web server ====
static const char INDEX_HTML[] PROGMEM = R"HTML(<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESPHole</title>
<style>
body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:16px;max-width:720px}
h1{margin:0 0 12px;font-size:22px}h1 span{color:#4caf50}
.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.c{background:#1d1d1d;border-radius:10px;padding:12px}.c b{display:block;font-size:24px}
.c small{color:#999}button,input{font-size:15px;padding:8px 12px;border-radius:8px;border:1px solid #444;background:#222;color:#eee}
button{cursor:pointer}ul{padding-left:18px;color:#ccc;font-size:14px;word-break:break-all}
.row{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}#st.p{color:#ff9800}
</style></head><body>
<h1>ESP<span>Hole</span> <small id="st"></small></h1>
<div class="g">
<div class="c"><small>Queries</small><b id="q">-</b></div>
<div class="c"><small>Blocked (Nah!)</small><b id="b">-</b></div>
<div class="c"><small>Blocked %</small><b id="pc">-</b></div>
<div class="c"><small>Domains in list</small><b id="n">-</b></div>
<div class="c"><small>Forwarded / timeouts</small><b id="f">-</b></div>
<div class="c"><small>Free heap / uptime</small><b id="h">-</b></div>
</div>
<div class="row"><button onclick="act('/api/pause')">Pause / resume</button>
<button onclick="act('/api/reload')">Reload list</button></div>
<div class="row"><input id="d" placeholder="test a domain"><button onclick="chk()">Check</button><span id="r"></span></div>
<form class="row" method="POST" action="/upload" enctype="multipart/form-data">
<input type="file" name="f" accept=".bin"><button>Upload blocklist.bin</button></form>
<h3>Recently blocked</h3><ul id="rec"></ul>
<script>
function fmt(s){let h=Math.floor(s/3600),m=Math.floor(s%3600/60);return h+'h '+m+'m'}
async function load(){try{const j=await(await fetch('/api/stats')).json();
q.textContent=j.queries;b.textContent=j.blocked;
pc.textContent=j.queries?(100*j.blocked/j.queries).toFixed(1)+'%':'0%';
n.textContent=j.listSize+' ('+j.listStore+')';f.textContent=j.forwarded+' / '+j.timeouts;
h.textContent=Math.round(j.heap/1024)+'K / '+fmt(j.uptime);
st.textContent=j.paused?'PAUSED':'active';st.className=j.paused?'p':'';
rec.innerHTML=j.recent.map(x=>'<li>'+x+'</li>').join('')}catch(e){}}
async function act(u){await fetch(u,{method:'POST'});load()}
async function chk(){const v=encodeURIComponent(d.value.trim());if(!v)return;
const j=await(await fetch('/api/check?d='+v)).json();r.textContent=j.blocked?'blocked':'allowed'}
load();setInterval(load,2000);
</script></body></html>)HTML";

static bool requireAuth() {
  if (!web.authenticate(WEB_USER, WEB_PASS)) { web.requestAuthentication(); return false; }
  return true;
}

static void handleStats() {
  String j; j.reserve(2000);
  j += "{\"queries\":";   j += st.queries;
  j += ",\"blocked\":";   j += st.blocked;
  j += ",\"forwarded\":"; j += st.forwarded;
  j += ",\"answered\":";  j += st.answered;
  j += ",\"timeouts\":";  j += st.timeouts;
  j += ",\"dropped\":";   j += st.dropped;
  j += ",\"malformed\":"; j += st.malformed;
  j += ",\"listSize\":";  j += hashCount;
  j += ",\"listStore\":\""; j += fileMode ? "flash" : (inPsram ? "PSRAM" : "RAM"); j += "\"";
  j += ",\"paused\":";    j += paused ? "true" : "false";
  j += ",\"heap\":";      j += ESP.getFreeHeap();
  j += ",\"uptime\":";    j += (uint32_t)(millis() / 1000);
  j += ",\"upstream\":\""; j += upstreams[upIdx].toString(); j += "\"";
  j += ",\"recent\":[";
  for (int i = 0; i < recentCount; i++) {
    int idx = (recentHead - 1 - i + RECENT_N) % RECENT_N;   // newest first
    if (i) j += ",";
    j += "\""; j += recent[idx]; j += "\"";
  }
  j += "]}";
  web.send(200, "application/json", j);
}

static void handleCheck() {
  String d = web.arg("d");
  d.trim(); d.toLowerCase();
  if (d.endsWith(".")) d.remove(d.length() - 1);
  bool b = d.length() && d.length() < 254 && inBlocklist(d.c_str());
  web.send(200, "application/json", String("{\"blocked\":") + (b ? "true" : "false") + "}");
}

static File uploadFile;
static bool uploadAuthorized = false;

static void handleUploadData() {
  HTTPUpload& up = web.upload();
  if (up.status == UPLOAD_FILE_START) {
    uploadAuthorized = web.authenticate(WEB_USER, WEB_PASS);
    if (!uploadAuthorized) return;
    freeList();                         // close the old list before replacing it
    LittleFS.remove(LIST_PATH);
    uploadFile = LittleFS.open(LIST_PATH, "w");
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (uploadAuthorized && uploadFile) uploadFile.write(up.buf, up.currentSize);
  } else if (up.status == UPLOAD_FILE_END || up.status == UPLOAD_FILE_ABORTED) {
    if (uploadFile) uploadFile.close();
  }
}

static void handleUploadDone() {
  if (!uploadAuthorized) { web.requestAuthentication(); return; }
  bool ok = loadBlocklist();
  web.send(200, "text/html", ok
    ? "<meta http-equiv='refresh' content='2;url=/'>Blocklist loaded."
    : "<meta http-equiv='refresh' content='4;url=/'>Upload failed or file is not a valid blocklist.bin");
}

static void setupWeb() {
  web.on("/", HTTP_GET, [] { web.send_P(200, "text/html", INDEX_HTML); });
  web.on("/api/stats", HTTP_GET, handleStats);
  web.on("/api/check", HTTP_GET, handleCheck);
  web.on("/api/pause", HTTP_POST, [] {
    if (!requireAuth()) return;
    paused = !paused;
    web.send(200, "application/json", paused ? "{\"paused\":true}" : "{\"paused\":false}");
  });
  web.on("/api/reload", HTTP_POST, [] {
    if (!requireAuth()) return;
    bool ok = loadBlocklist();
    web.send(200, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
  });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUploadData);
  web.onNotFound([] { web.send(404, "text/plain", "not found"); });
  web.begin();
}

// ======================================================== Onboard IO ======
// The WS2812 is only rewritten when the colour changes, so the DNS loop
// is not slowed down by LED traffic.
static uint32_t lastRgb = 0xFFFFFFFF;

static void setRgb(uint8_t r, uint8_t g, uint8_t b) {
#if USE_RGB_LED
  uint32_t c = ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
  if (c == lastRgb) return;
  lastRgb = c;
  RGB_WRITE(PIN_RGB_LED, r, g, b);
#endif
}

static uint8_t scale(uint8_t v) { return (uint16_t)v * RGB_BRIGHTNESS / 255; }

static void updateLeds() {
  uint32_t now = millis();
  bool blink = (now / 250) % 2;
  if (!WiFi.isConnected())          { blink ? setRgb(0, 0, scale(255)) : setRgb(0, 0, 0); return; }
  if (now < blockLedUntil)          { setRgb(scale(255), 0, 0); return; }
  if (hashCount == 0)               { blink ? setRgb(scale(200), 0, scale(255)) : setRgb(0, 0, 0); return; }
  if (paused)                       { setRgb(scale(255), scale(110), 0); return; }
  setRgb(0, scale(255), 0);
}

static void pollButton() {
  bool r = digitalRead(PIN_BUTTON);
  if (r != btnRaw) { btnRaw = r; btnChangedAt = millis(); }
  if (millis() - btnChangedAt > 40 && r != btnStable) {
    btnStable = r;
    if (btnStable == LOW) {
      paused = !paused;
      Serial.printf("[btn] blocking %s\n", paused ? "paused" : "resumed");
    }
  }
}

static void connectWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(HOSTNAME);
#if USE_STATIC_IP
  WiFi.config(IPAddress(STATIC_IP), IPAddress(GATEWAY_IP), IPAddress(SUBNET_MASK),
              upstreams[0], upstreams[1]);
#endif
  WiFi.setSleep(false);                     // lower DNS latency
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("[wifi] connecting");
  uint32_t t0 = millis();
  while (!WiFi.isConnected() && millis() - t0 < 20000) { updateLeds(); delay(100); Serial.print("."); }
  Serial.println();
  if (WiFi.isConnected())
    Serial.printf("[wifi] connected, IP %s\n", WiFi.localIP().toString().c_str());
  else
    Serial.println("[wifi] not connected yet, will keep trying");
}

// ============================================================ Arduino =====
void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println("\nESPHole S3 (zero-solder) starting");
  Serial.printf("[hw] PSRAM %s, %u KB free\n", psramFound() ? "found" : "NOT found",
                (unsigned)(ESP.getFreePsram() / 1024));
  if (!psramFound()) Serial.println("[hw] set Tools > PSRAM > QSPI PSRAM for this N8R2 board");

  pinMode(PIN_BUTTON, INPUT_PULLUP);        // onboard BOOT button
  setRgb(0, 0, 0);

  if (!LittleFS.begin(true)) Serial.println("[fs] LittleFS mount failed");
  loadBlocklist();

  connectWiFi();
  dnsUdp.begin(DNS_PORT);
  upUdp.begin(UPSTREAM_LOCAL_PORT);
  if (MDNS.begin(HOSTNAME)) MDNS.addService("http", "tcp", 80);
  setupWeb();
  Serial.println("[dns] ready on port 53");
}

void loop() {
  for (int i = 0; i < 16 && handleClientPacket(); i++) {}
  for (int i = 0; i < 16 && handleUpstreamPacket(); i++) {}
  web.handleClient();

  static uint32_t lastSweep = 0;
  uint32_t now = millis();
  if (now - lastSweep > 250) { lastSweep = now; sweepTimeouts(); }

  // Wi-Fi watchdog: kick a reconnect if it stays down for 15 s
  if (!WiFi.isConnected()) {
    if (wifiLostAt == 0) wifiLostAt = now;
    else if (now - wifiLostAt > 15000) { WiFi.reconnect(); wifiLostAt = now; }
  } else {
    wifiLostAt = 0;
  }

  pollButton();
  updateLeds();
  delay(1);   // yield to the Wi-Fi stack
}
