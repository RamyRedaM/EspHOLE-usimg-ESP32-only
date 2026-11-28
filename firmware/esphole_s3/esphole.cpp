// ============================================================================
//  EspHOLE S3 (esphole.cpp, all the firmware code) : zero-solder network-wide DNS ad blocker (Pi-hole style)
//
//  Hardware : ESP32-S3 dev board with ESP32-S3-WROOM-1 N8R2
//             (8 MB flash, 2 MB PSRAM). One USB-C cable, nothing else.
//  Core     : Arduino-ESP32 3.x or 4.x (board "ESP32S3 Dev Module")
//  Libraries: none beyond the ESP32 core
//
//  What it does
//  * First start: opens Wi-Fi "EspHOLE-Setup". Join it from your phone,
//    pick your home Wi-Fi, type the password, choose a fixed IP. Saved in flash.
//  * Answers DNS on UDP port 53. Blocked names get 0.0.0.0 / ::, the rest
//    is forwarded to Cloudflare (Quad9 as backup) and relayed back.
//  * Downloads its own blocklist from the internet (HaGeZi PRO + YouTube + SmartTV by
//    default), keeps it in PSRAM and saves a copy in flash.
//  * Web dashboard at http://esphole.local : stats, pause, update list,
//    test a domain, Wi-Fi settings, upload your own blocklist.bin.
//
//  Onboard RGB LED (GPIO48)
//    cyan, slow blink : setup mode, join Wi-Fi "EspHOLE-Setup"
//    blue blinking    : connecting to your Wi-Fi
//    white blinking   : downloading the blocklist
//    purple blinking  : no blocklist yet
//    green            : running, blocking
//    amber            : paused
//    red flash        : an ad / tracker was just blocked
//
//  Onboard BOOT button (GPIO0)
//    short press      : pause / resume blocking
//    hold 5 seconds   : forget Wi-Fi and restart in setup mode
// ============================================================================
#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <ESPmDNS.h>
#include <LittleFS.h>
#include <Preferences.h>
#include "config.h"

#if !defined(CONFIG_IDF_TARGET_ESP32S3)
  #warning "Built for the ESP32-S3. Select Tools > Board > esp32 > ESP32S3 Dev Module."
#endif

#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
  #define RGB_WRITE(pin, r, g, b) rgbLedWrite(pin, r, g, b)
#else
  #define RGB_WRITE(pin, r, g, b) neopixelWrite(pin, r, g, b)
#endif

// ------------------------------------------------------------ Constants ----
static const uint16_t DNS_PORT            = 53;
static const uint16_t UPSTREAM_LOCAL_PORT = 53053;
static const size_t   PKT_MAX             = 1500;
static const int      PENDING_SLOTS       = 64;
static const uint32_t PENDING_TIMEOUT_MS  = 2500;
static const int      RECENT_N            = 20;
static const char*    LIST_PATH           = "/blocklist.bin";
static const char*    LIST_TMP            = "/blocklist.tmp";
static const char*    FW_VERSION          = "S3-2.1";
static const uint32_t MAX_DOMAINS         = 450000;

// --------------------------------------------------------------- Globals ----
WiFiUDP     dnsUdp;    // clients  <-> EspHOLE
WiFiUDP     upUdp;     // EspHOLE  <-> upstream resolver
WebServer   web(80);
DNSServer   captiveDns;
Preferences prefs;

static uint8_t pkt[PKT_MAX];

IPAddress upstreams[2] = { IPAddress(UPSTREAM_DNS_1), IPAddress(UPSTREAM_DNS_2) };
uint8_t   upIdx = 0;
uint8_t   consecutiveTimeouts = 0;

struct Pending {
  bool      used;
  uint16_t  origId, newId;
  IPAddress ip;
  uint16_t  port;
  uint32_t  t;
};
Pending pend[PENDING_SLOTS];

struct Stats {
  uint32_t queries, blocked, forwarded, answered, timeouts, dropped, malformed;
} st = {};

// Blocklist download working buffer
struct DlCtx { uint32_t* buf; uint32_t cap; uint32_t n; };

// Settings saved in flash (NVS)
struct Settings {
  String ssid, pass, webPass;
  String ip;                 // "" = automatic (DHCP)
  String gw, mask;           // learned from DHCP, used for the fixed IP
} cfg;

bool     setupMode = false;
bool     paused    = false;
char     recent[RECENT_N][64];
uint8_t  recentHead = 0, recentCount = 0;

// Blocklist in memory
uint32_t* hashes    = nullptr;
uint32_t  hashCount = 0;
bool      fileMode  = false;   // true = binary search directly in flash
bool      inPsram   = false;
File      listFile;
uint32_t  listUpdatedAt = 0;   // millis() of the last successful load

// Background download
volatile bool     dlRunning = false;
volatile bool     dlReady   = false;
volatile bool     dlFailed  = false;
volatile bool     dlSaveInLoop = false;
bool              dlHadList = false;
bool              tempFileMode = false;   // list served from flash during a download
bool              autoUpdate = true;      // weekly download on/off (saved in flash)
volatile uint32_t dlCount   = 0;
uint32_t*         dlBuf     = nullptr;
bool              dlInPsram = false;
char              dlStatus[80] = "idle";   // written by the download task
uint32_t          lastAutoUpdate = 0;

static void setDl(const char* fmt, ...) {
  va_list ap; va_start(ap, fmt);
  vsnprintf(dlStatus, sizeof(dlStatus), fmt, ap);
  va_end(ap);
}

// UI state
uint32_t blockLedUntil = 0;
bool     btnStable = HIGH, btnRaw = HIGH;
uint32_t btnChangedAt = 0, btnDownAt = 0;
bool     btnLongDone = false;
uint32_t wifiLostAt = 0;
String   scanOptions;          // <option> list for the setup page

// =========================================================== Utilities ====
static uint32_t fnv1a(const char* s, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 16777619u; }
  return h;
}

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
    dst[i] = ok ? c : '?';
  }
  dst[i] = 0;
  recentHead = (recentHead + 1) % RECENT_N;
  if (recentCount < RECENT_N) recentCount++;
}

static String htmlEscape(const String& s) {
  String o; o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;";
    else if (c == '&') o += "&amp;"; else if (c == '"') o += "&quot;";
    else o += c;
  }
  return o;
}

// ============================================================ Settings ====
static void loadSettings() {
  prefs.begin("esphole", true);
  cfg.ssid    = prefs.getString("ssid", DEFAULT_WIFI_SSID);
  cfg.pass    = prefs.getString("pass", DEFAULT_WIFI_PASS);
  cfg.webPass = prefs.getString("webpass", DEFAULT_WEB_PASS);
  cfg.ip      = prefs.getString("ip", "");
  cfg.gw      = prefs.getString("gw", "");
  cfg.mask    = prefs.getString("mask", "");
  autoUpdate  = prefs.getBool("autoupd", BLOCKLIST_AUTO_UPDATE_HOURS > 0);
  prefs.end();
}

static void saveAutoUpdate() {
  prefs.begin("esphole", false);
  prefs.putBool("autoupd", autoUpdate);
  prefs.end();
}

static void saveSettings() {
  prefs.begin("esphole", false);
  prefs.putString("ssid", cfg.ssid);
  prefs.putString("pass", cfg.pass);
  prefs.putString("webpass", cfg.webPass);
  prefs.putString("ip", cfg.ip);
  prefs.putString("gw", cfg.gw);
  prefs.putString("mask", cfg.mask);
  prefs.end();
}

static void forgetWifi() {
  prefs.begin("esphole", false);
  prefs.remove("ssid"); prefs.remove("pass");
  prefs.remove("ip");   prefs.remove("gw"); prefs.remove("mask");
  prefs.end();
}

// ============================================================= RGB LED ====
static uint32_t lastRgb = 0xFFFFFFFF;

static void setRgb(uint8_t r, uint8_t g, uint8_t b) {
#if USE_RGB_LED
  uint32_t c = ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
  if (c == lastRgb) return;            // only talk to the LED when it changes
  lastRgb = c;
  RGB_WRITE(PIN_RGB_LED, r, g, b);
#else
  (void)r; (void)g; (void)b;
#endif
}

static uint8_t sc(uint8_t v) { return (uint16_t)v * LED_BRIGHTNESS / 255; }

static void updateLed() {
  uint32_t now = millis();
  bool fast = (now / 250) % 2, slow = (now / 800) % 2;
  if (btnStable == LOW && now - btnDownAt > 1500) {     // holding BOOT: warn
    fast ? setRgb(sc(255), sc(255), sc(255)) : setRgb(0, 0, 0); return;
  }
  if (setupMode)               { slow ? setRgb(0, sc(255), sc(255)) : setRgb(0, 0, 0); return; }
  if (!WiFi.isConnected())     { fast ? setRgb(0, 0, sc(255)) : setRgb(0, 0, 0); return; }
  if (now < blockLedUntil)     { setRgb(sc(255), 0, 0); return; }
  if (dlRunning)               { slow ? setRgb(sc(200), sc(200), sc(200)) : setRgb(0, 0, 0); return; }
  if (hashCount == 0)          { fast ? setRgb(sc(200), 0, sc(255)) : setRgb(0, 0, 0); return; }
  if (paused)                  { setRgb(sc(255), sc(110), 0); return; }
  setRgb(0, sc(255), 0);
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
  if (!f) { Serial.println("[list] no saved blocklist yet"); return false; }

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
  if (!p && ESP.getMaxAllocHeap() > bytes + 60000) p = malloc(bytes);

  if (p) {
    if (f.read((uint8_t*)p, bytes) != bytes) { free(p); f.close(); Serial.println("[list] read error"); return false; }
    f.close();
    hashes = (uint32_t*)p;
  } else {
    listFile = f;
    fileMode = true;
  }
  hashCount = n;
  listUpdatedAt = millis();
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

static bool isBlocked(const char* name) { return !paused && inBlocklist(name); }

// ============================================ On-board blocklist download ====
// Runs as a separate task so DNS keeps working during the download.
// Parses hosts files ("0.0.0.0 ads.example.com"), plain lists and
// adblock lines ("||ads.example.com^"), hashes each domain with FNV-1a,
// sorts, removes duplicates, saves /blocklist.tmp, then hands the new
// table to the main loop.

static const char* const SKIP_NAMES[] = {
  "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
  "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes",
  "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
};

static bool validDomain(const char* d, size_t n) {
  if (n < 3 || n > 253) return false;
  bool dot = false, alpha = false;
  for (size_t i = 0; i < n; i++) {
    char c = d[i];
    if (c == '.') { dot = true; if (i == 0 || d[i - 1] == '.') return false; continue; }
    if ((c >= 'a' && c <= 'z') || c == '-' || c == '_') { alpha = true; continue; }
    if (c >= '0' && c <= '9') continue;
    return false;
  }
  if (!dot || !alpha) return false;          // no dot, or just an IP address
  for (size_t i = 0; i < sizeof(SKIP_NAMES) / sizeof(SKIP_NAMES[0]); i++)
    if (strlen(SKIP_NAMES[i]) == n && memcmp(SKIP_NAMES[i], d, n) == 0) return false;
  return true;
}

static bool looksLikeIp(const char* t) {
  for (; *t; t++) if (!((*t >= '0' && *t <= '9') || *t == '.' || *t == ':' || (*t >= 'a' && *t <= 'f'))) return false;
  return true;
}

static void addDomain(DlCtx& c, char* d) {
  size_t n = strlen(d);
  while (n && d[n - 1] == '.') d[--n] = 0;
  if (!validDomain(d, n)) return;
  for (size_t i = 0; i < sizeof(ALLOWLIST) / sizeof(ALLOWLIST[0]); i++)
    if (domainMatch(d, ALLOWLIST[i])) return;
  if (c.n < c.cap) c.buf[c.n++] = fnv1a(d, n);
}

static void parseLine(DlCtx& c, char* line) {
  char* hash = strchr(line, '#'); if (hash) *hash = 0;
  for (char* p = line; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
  while (*line == ' ' || *line == '\t') line++;
  if (!*line || *line == '!' || *line == '[') return;

  if (line[0] == '|' && line[1] == '|') {          // adblock syntax
    char* end = strchr(line, '^');
    if (!end || strchr(line, '$')) return;
    *end = 0;
    addDomain(c, line + 2);
    return;
  }
  char* tok[8]; int nt = 0;
  char* save = nullptr;
  for (char* t = strtok_r(line, " \t\r", &save); t && nt < 8; t = strtok_r(nullptr, " \t\r", &save)) tok[nt++] = t;
  if (nt == 1) { addDomain(c, tok[0]); return; }
  if (nt >= 2 && looksLikeIp(tok[0])) for (int i = 1; i < nt; i++) addDomain(c, tok[i]);
}

static int cmpU32(const void* a, const void* b) {
  uint32_t x = *(const uint32_t*)a, y = *(const uint32_t*)b;
  return x < y ? -1 : (x > y ? 1 : 0);
}

static bool fetchSource(DlCtx& c, const char* url) {
  WiFiClientSecure tls;
  tls.setInsecure();               // public lists only; nothing secret is sent
  HTTPClient http;
  http.useHTTP10(true);            // no chunked encoding, plain stream
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  http.setTimeout(15000);
  http.setUserAgent("EspHOLE/2.0");
  if (!http.begin(tls, url)) { setDl("bad URL"); return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) {
    setDl("HTTP error %d", code);
    http.end();
    return false;
  }
  int expected = http.getSize();             // -1 when the server does not say
  size_t got = 0;
  auto* s = http.getStreamPtr();
  static char line[512];
  size_t ll = 0;
  uint8_t chunk[1024];
  uint32_t lastData = millis();
  while (http.connected() || s->available()) {
    int avail = s->available();
    if (avail <= 0) {
      if (millis() - lastData > 15000) break;
      delay(5);
      continue;
    }
    int r = s->readBytes(chunk, avail > (int)sizeof(chunk) ? sizeof(chunk) : avail);
    lastData = millis();
    got += r;
    for (int i = 0; i < r; i++) {
      char ch = (char)chunk[i];
      if (ch == '\n') { line[ll] = 0; parseLine(c, line); ll = 0; }
      else if (ll < sizeof(line) - 1) line[ll++] = ch;
    }
    if (c.n >= c.cap) break;
  }
  if (ll) { line[ll] = 0; parseLine(c, line); }
  http.end();
  if (expected > 0 && got < (size_t)expected && c.n < c.cap) {
    setDl("download cut off (%u of %d bytes)", (unsigned)got, expected);
    return false;
  }
  return true;
}

// Space left in the LittleFS partition, in bytes
static size_t fsFree() {
  size_t t = LittleFS.totalBytes(), u = LittleFS.usedBytes();
  return t > u ? t - u : 0;
}

// Before a download: move the current list out of PSRAM and keep blocking
// by searching the saved copy in flash. This frees the whole PSRAM for the
// new list, so lists of 300,000+ domains can be downloaded.
static bool switchToFileMode() {
  if (fileMode || !hashes) return fileMode;
  File f = LittleFS.open(LIST_PATH, "r");
  if (!f) return false;
  uint8_t hdr[8]; uint32_t n = 0;
  bool ok = f.read(hdr, 8) == 8 && memcmp(hdr, "EHB1", 4) == 0;
  if (ok) { memcpy(&n, hdr + 4, 4); ok = (size_t)f.size() == 8 + (size_t)n * 4 && n > 0; }
  if (!ok) { f.close(); return false; }       // no good copy in flash: keep RAM list
  free(hashes); hashes = nullptr;
  listFile = f; hashCount = n; fileMode = true; inPsram = false;
  tempFileMode = true;
  Serial.printf("[update] serving %lu domains from flash during download\n", (unsigned long)n);
  return true;
}

static void finishTask(const char* msg) {
  if (msg) setDl("%s", msg);
  dlFailed = true;
  dlRunning = false;
  vTaskDelete(nullptr);
}

static void downloadTask(void*) {
  LittleFS.remove(LIST_TMP);                  // leftover from an interrupted update

  size_t freeBytes = psramFound() ? ESP.getMaxAllocPsram() : ESP.getMaxAllocHeap();
  size_t margin = psramFound() ? 128 * 1024 : 80 * 1024;
  uint32_t cap = freeBytes > margin ? (freeBytes - margin) / 4 : 0;
  if (cap > MAX_DOMAINS) cap = MAX_DOMAINS;
  if (cap < 1000) { finishTask("not enough memory"); return; }

  uint32_t* buf = psramFound() ? (uint32_t*)ps_malloc(cap * 4) : nullptr;
  bool inPs = buf != nullptr;
  if (!buf) buf = (uint32_t*)malloc(cap * 4);
  if (!buf) { finishTask("not enough memory"); return; }
  Serial.printf("[update] room for %lu domains\n", (unsigned long)cap);

  DlCtx c = { buf, cap, 0 };
  const size_t nSrc = sizeof(BLOCKLIST_SOURCES) / sizeof(BLOCKLIST_SOURCES[0]);
  size_t ok = 0;
  for (size_t i = 0; i < nSrc; i++) {
    setDl("downloading list %u of %u", (unsigned)(i + 1), (unsigned)nSrc);
    Serial.printf("[update] %s\n", BLOCKLIST_SOURCES[i]);
    if (fetchSource(c, BLOCKLIST_SOURCES[i])) ok++;
    else Serial.printf("[update] list %u failed: %s\n", (unsigned)(i + 1), dlStatus);
    Serial.printf("[update] %lu domains so far\n", (unsigned long)c.n);
  }
  // Keep the old list unless every source arrived (or there is no list at all)
  if (c.n == 0 || (ok < nSrc && dlHadList)) {
    free(buf);
    char m[80];
    snprintf(m, sizeof(m), "update failed (%u of %u lists), old list kept",
             (unsigned)(nSrc - ok), (unsigned)nSrc);
    finishTask(m);
    return;
  }

  setDl("sorting %lu domains", (unsigned long)c.n);
  qsort(buf, c.n, 4, cmpU32);
  uint32_t u = 0;
  for (uint32_t i = 0; i < c.n; i++) if (u == 0 || buf[i] != buf[u - 1]) buf[u++] = buf[i];

  // Save next to the old copy when there is room. Otherwise the main loop
  // deletes the old copy first and saves this one (it is safe in RAM).
  size_t need = 8 + (size_t)u * 4 + 16 * 1024;
  bool saved = false;
  if (fsFree() >= need) {
    setDl("saving");
    File f = LittleFS.open(LIST_TMP, "w");
    if (f) {
      uint8_t hdr[8] = { 'E', 'H', 'B', '1' };
      memcpy(hdr + 4, &u, 4);
      saved = f.write(hdr, 8) == 8 && f.write((uint8_t*)buf, (size_t)u * 4) == (size_t)u * 4;
      f.close();
    }
    if (!saved) LittleFS.remove(LIST_TMP);
  }

  dlBuf = buf; dlInPsram = inPs; dlCount = u; dlSaveInLoop = !saved;
  setDl("updated, %lu domains%s", (unsigned long)u, c.n >= cap ? " (list was cut: too big)" : "");
  dlReady = true;                 // main loop swaps it in
  dlRunning = false;
  vTaskDelete(nullptr);
}

static bool startBlocklistUpdate() {
  if (dlRunning || dlReady || dlFailed || !WiFi.isConnected()) return false;
  lastAutoUpdate = millis();
  dlHadList = hashCount > 0;
  switchToFileMode();             // frees PSRAM if a saved copy exists
  dlRunning = true;
  setDl("starting");
  if (xTaskCreatePinnedToCore(downloadTask, "listdl", 16384, nullptr, 1, nullptr, 0) != pdPASS) {
    dlRunning = false; setDl("could not start task");
    if (tempFileMode) { tempFileMode = false; loadBlocklist(); }
    return false;
  }
  return true;
}

static bool writeListFile(const uint32_t* h, uint32_t n) {
  File f = LittleFS.open(LIST_PATH, "w");
  if (!f) return false;
  uint8_t hdr[8] = { 'E', 'H', 'B', '1' };
  memcpy(hdr + 4, &n, 4);
  bool ok = f.write(hdr, 8) == 8 && f.write((const uint8_t*)h, (size_t)n * 4) == (size_t)n * 4;
  f.close();
  if (!ok) LittleFS.remove(LIST_PATH);
  return ok;
}

static void finishDownload() {          // called from loop() only
  if (dlFailed) {                       // put the old list back into PSRAM
    dlFailed = false;
    if (tempFileMode) { tempFileMode = false; loadBlocklist(); }
    return;
  }
  if (!dlReady) return;
  freeList();                           // closes the old file too
  tempFileMode = false;
  bool saved;
  if (!dlSaveInLoop && LittleFS.exists(LIST_TMP)) {
    LittleFS.remove(LIST_PATH);
    saved = LittleFS.rename(LIST_TMP, LIST_PATH);
  } else {
    Serial.println("[update] flash too full for two copies: replacing the old one");
    LittleFS.remove(LIST_TMP);
    LittleFS.remove(LIST_PATH);
    saved = writeListFile(dlBuf, dlCount);
  }
  hashes = dlBuf; hashCount = dlCount; inPsram = dlInPsram; fileMode = false;
  dlBuf = nullptr; dlReady = false;
  listUpdatedAt = millis();
  if (!saved) {
    setDl("updated, %lu domains (too big for flash: lost on restart)", (unsigned long)hashCount);
  }
  Serial.printf("[update] new blocklist active: %lu domains, %s\n", (unsigned long)hashCount,
                saved ? "saved" : "NOT saved");
}

// ========================================================= DNS engine =====
static size_t parseQuestion(const uint8_t* p, size_t len, char* name, size_t nameMax, uint16_t& qtype) {
  size_t i = 12, o = 0;
  while (true) {
    if (i >= len) return 0;
    uint8_t l = p[i++];
    if (l == 0) break;
    if (l & 0xC0) return 0;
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
  memcpy(out, pkt, qend);
  out[2] = 0x80 | (pkt[2] & 0x79);
  out[3] = 0x80;
  const bool isA = (qtype == 1), isAAAA = (qtype == 28);
  out[4] = 0; out[5] = 1;
  out[6] = 0; out[7] = (isA || isAAAA) ? 1 : 0;
  out[8] = out[9] = out[10] = out[11] = 0;
  size_t o = qend;
  if (isA || isAAAA) {
    out[o++] = 0xC0; out[o++] = 0x0C;
    out[o++] = 0;    out[o++] = (uint8_t)qtype;
    out[o++] = 0;    out[o++] = 1;
    uint32_t ttl = BLOCK_TTL;
    out[o++] = ttl >> 24; out[o++] = ttl >> 16; out[o++] = ttl >> 8; out[o++] = ttl;
    uint8_t rdlen = isA ? 4 : 16;
    out[o++] = 0; out[o++] = rdlen;
    memset(out + o, 0, rdlen); o += rdlen;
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
  p.used = true;
  p.origId = ((uint16_t)pkt[0] << 8) | pkt[1];
  p.newId  = (uint16_t)esp_random();
  p.ip = ip; p.port = port; p.t = millis();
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
  if (pkt[2] & 0x80) return true;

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
  if (src != upstreams[0] && src != upstreams[1]) return true;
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

// ======================================================== Web pages ======
static const char CSS[] PROGMEM = R"CSS(
body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:16px;max-width:720px}
h1{margin:0 0 12px;font-size:22px}h1 span{color:#4caf50}h3{margin:20px 0 8px}
.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.c{background:#1d1d1d;border-radius:10px;padding:12px}.c b{display:block;font-size:22px}
.c small,label{color:#999;font-size:13px}
button,input,select{font-size:15px;padding:9px 12px;border-radius:8px;border:1px solid #444;background:#222;color:#eee}
input,select{width:100%;box-sizing:border-box;margin:4px 0 10px}button{cursor:pointer}
.ok{background:#2e7d32;border-color:#2e7d32}ul{padding-left:18px;color:#ccc;font-size:14px;word-break:break-all}
.row{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0;align-items:center}.row input{width:auto;flex:1;margin:0}
#st.p{color:#ff9800}a{color:#81c784}.note{color:#aaa;font-size:13px}
)CSS";

static String pageHead(const char* title) {
  String h = F("<!doctype html><html><head><meta charset='utf-8'>"
               "<meta name='viewport' content='width=device-width,initial-scale=1'><title>");
  h += title; h += F("</title><style>"); h += FPSTR(CSS); h += F("</style></head><body>");
  return h;
}

// ---- Setup page (setup mode, and /wifi when connected)
static String wifiForm(bool inSetup) {
  String h = pageHead("EspHOLE Wi-Fi setup");
  h += F("<h1>Esp<span>HOLE</span> Wi-Fi setup</h1>");
  if (inSetup) h += F("<p class='note'>Choose your home Wi-Fi. EspHOLE will restart and join it.</p>");
  h += F("<form method='POST' action='/save'>"
         "<label>Wi-Fi network</label><select name='ssid_sel' onchange=\"document.getElementById('ss').value=this.value\">"
         "<option value=''>pick from the list or type below</option>");
  h += scanOptions;
  h += F("</select><label>Network name (SSID)</label><input id='ss' name='ssid' maxlength='32' value='");
  h += htmlEscape(cfg.ssid);
  h += F("'><label>Wi-Fi password</label><input name='pass' type='password' maxlength='63' placeholder='");
  h += cfg.pass.length() ? F("leave blank to keep the saved one") : F("password");
  h += F("'><label>Fixed IP for EspHOLE (recommended, e.g. 192.168.1.53). Leave blank for automatic.</label>"
         "<input name='ip' maxlength='15' value='");
  h += htmlEscape(cfg.ip);
  h += F("' placeholder='192.168.1.53'><label>Dashboard password (user: admin)</label>"
         "<input name='webpass' type='password' maxlength='32' placeholder='leave blank to keep the current one'>"
         "<button class='ok'>Save and restart</button></form>");
  h += F("<p class='note'><a href='/rescan'>Scan again</a> if your network is not in the list. "
         "Only 2.4 GHz networks are visible to the ESP32.</p></body></html>");
  return h;
}

static void scanNetworks() {
  Serial.println("[wifi] scanning");
  int n = WiFi.scanNetworks();
  scanOptions = "";
  for (int i = 0; i < n; i++) {
    String s = WiFi.SSID(i);
    String esc = htmlEscape(s);
    if (!s.length() || scanOptions.indexOf(String("value=\"") + esc + "\"") >= 0) continue;
    scanOptions += String("<option value=\"") + esc + "\">" + esc +
                   " (" + String(WiFi.RSSI(i)) + " dBm)</option>";
  }
  WiFi.scanDelete();
}

static void handleSave() {
  String ssid = web.arg("ssid"); ssid.trim();
  if (!ssid.length()) ssid = web.arg("ssid_sel");
  if (!ssid.length()) { web.send(400, "text/plain", "Please choose a Wi-Fi network."); return; }
  String ip = web.arg("ip"); ip.trim();
  IPAddress test;
  if (ip.length() && !test.fromString(ip)) { web.send(400, "text/plain", "The fixed IP is not valid."); return; }

  if (ssid != cfg.ssid || ip != cfg.ip) { cfg.gw = ""; cfg.mask = ""; }   // learn again
  cfg.ssid = ssid;
  if (web.arg("pass").length()) cfg.pass = web.arg("pass");
  cfg.ip = ip;
  if (web.arg("webpass").length()) cfg.webPass = web.arg("webpass");
  saveSettings();

  String h = pageHead("Saved");
  h += F("<h1>Saved</h1><p>EspHOLE is restarting and joining <b>");
  h += htmlEscape(ssid);
  h += F("</b>.</p><p>Reconnect your phone to your home Wi-Fi, then open <b>http://esphole.local</b>");
  if (ip.length()) { h += F(" or <b>http://"); h += ip; h += F("</b>"); }
  h += F(".</p><p class='note'>If the LED goes back to slow cyan, the password was wrong: join EspHOLE-Setup again.</p></body></html>");
  web.send(200, "text/html", h);
  delay(1500);
  ESP.restart();
}

static bool requireAuth() {
  if (!web.authenticate(WEB_USER, cfg.webPass.c_str())) { web.requestAuthentication(); return false; }
  return true;
}

// ---- Dashboard
static const char INDEX_HTML[] PROGMEM = R"HTML(
<h1>Esp<span>HOLE</span> <small id="st"></small></h1>
<div class="g">
<div class="c"><small>Queries</small><b id="q">-</b></div>
<div class="c"><small>Blocked</small><b id="b">-</b></div>
<div class="c"><small>Blocked %</small><b id="pc">-</b></div>
<div class="c"><small>Domains in list</small><b id="n">-</b></div>
<div class="c"><small>Forwarded / timeouts</small><b id="f">-</b></div>
<div class="c"><small>Uptime / free RAM</small><b id="h">-</b></div>
</div>
<div class="row"><button onclick="act('/api/pause')">Pause / resume</button>
<button onclick="act('/api/update')">Update blocklist now</button>
<button id="au" onclick="act('/api/autoupdate')">Weekly auto-update</button>
<span class="note" id="dl"></span></div>
<div class="row"><input id="d" placeholder="test a domain, e.g. doubleclick.net"><button onclick="chk()">Check</button><span id="r"></span></div>
<h3>Recently blocked</h3><ul id="rec"></ul>
<h3>Settings</h3>
<div class="row"><a href="/wifi">Wi-Fi, fixed IP and password</a></div>
<form class="row" method="POST" action="/upload" enctype="multipart/form-data">
<input type="file" name="f" accept=".bin"><button>Upload my own blocklist.bin</button></form>
<div class="row"><button onclick="if(confirm('Restart EspHOLE?'))act('/api/restart')">Restart</button>
<span class="note" id="info"></span></div>
<script>
function fmt(s){let d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return(d?d+'d ':'')+h+'h '+m+'m'}
async function load(){try{const j=await(await fetch('/api/stats')).json();
q.textContent=j.queries;b.textContent=j.blocked;
pc.textContent=j.queries?(100*j.blocked/j.queries).toFixed(1)+'%':'0%';
n.textContent=j.listSize+' ('+j.listStore+')';f.textContent=j.forwarded+' / '+j.timeouts;
h.textContent=fmt(j.uptime)+' / '+Math.round(j.heap/1024)+'K';
st.textContent=j.paused?'PAUSED':'active';st.className=j.paused?'p':'';
dl.textContent='List: '+j.dl;
au.textContent='Weekly auto-update: '+(j.auto&&j.autoHours?'ON':'OFF');
info.textContent='IP '+j.ip+' | Wi-Fi '+j.ssid+' '+j.rssi+' dBm | upstream '+j.upstream+' | fw '+j.fw;
rec.innerHTML=j.recent.map(x=>'<li>'+x+'</li>').join('')}catch(e){}}
async function act(u){await fetch(u,{method:'POST'});setTimeout(load,300)}
async function chk(){const v=encodeURIComponent(d.value.trim());if(!v)return;
const j=await(await fetch('/api/check?d='+v)).json();r.textContent=j.blocked?'blocked':'allowed'}
load();setInterval(load,2000);
</script></body></html>)HTML";

static void handleStats() {
  String j; j.reserve(2200);
  j += "{\"queries\":";   j += st.queries;
  j += ",\"blocked\":";   j += st.blocked;
  j += ",\"forwarded\":"; j += st.forwarded;
  j += ",\"timeouts\":";  j += st.timeouts;
  j += ",\"dropped\":";   j += st.dropped;
  j += ",\"listSize\":";  j += hashCount;
  j += ",\"listStore\":\""; j += fileMode ? (tempFileMode ? "flash, updating" : "flash") : (inPsram ? "PSRAM" : "RAM"); j += "\"";
  j += ",\"paused\":";    j += paused ? "true" : "false";
  j += ",\"heap\":";      j += ESP.getFreeHeap();
  j += ",\"uptime\":";    j += (uint32_t)(millis() / 1000);
  j += ",\"upstream\":\""; j += upstreams[upIdx].toString(); j += "\"";
  j += ",\"ip\":\"";      j += WiFi.localIP().toString(); j += "\"";
  j += ",\"ssid\":\"";    j += htmlEscape(WiFi.SSID()); j += "\"";
  j += ",\"rssi\":";      j += WiFi.RSSI();
  j += ",\"fw\":\"";      j += FW_VERSION; j += "\"";
  j += ",\"dl\":\"";      j += dlStatus; j += "\"";
  j += ",\"auto\":";    j += autoUpdate ? "true" : "false";
  j += ",\"autoHours\":"; j += (uint32_t)BLOCKLIST_AUTO_UPDATE_HOURS;
  j += ",\"recent\":[";
  for (int i = 0; i < recentCount; i++) {
    int idx = (recentHead - 1 - i + RECENT_N) % RECENT_N;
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
    uploadAuthorized = web.authenticate(WEB_USER, cfg.webPass.c_str()) && !dlRunning && !dlReady;
    if (!uploadAuthorized) return;
    freeList();
    LittleFS.remove(LIST_PATH);
    uploadFile = LittleFS.open(LIST_PATH, "w");
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (uploadAuthorized && uploadFile) uploadFile.write(up.buf, up.currentSize);
  } else if (up.status == UPLOAD_FILE_END || up.status == UPLOAD_FILE_ABORTED) {
    if (uploadFile) uploadFile.close();
  }
}

static void handleUploadDone() {
  if (!uploadAuthorized) {
    if (dlRunning) { web.send(409, "text/html", "<meta http-equiv='refresh' content='4;url=/'>A download is running. Try again in a minute."); return; }
    web.requestAuthentication(); return;
  }
  tempFileMode = false;
  bool ok = loadBlocklist();
  if (ok && autoUpdate) {          // keep the user's own list: stop the weekly download
    autoUpdate = false;
    saveAutoUpdate();
  }
  if (ok) setDl("your uploaded list, %lu domains", (unsigned long)hashCount);
  web.send(200, "text/html", ok
    ? "<meta http-equiv='refresh' content='4;url=/'>Blocklist loaded. Weekly auto-update is now OFF so your list is kept (turn it on from the dashboard)."
    : "<meta http-equiv='refresh' content='4;url=/'>Upload failed or the file is not a valid blocklist.bin");
}

static void setupWebNormal() {
  web.on("/", HTTP_GET, [] {
    String h = pageHead("EspHOLE"); h += FPSTR(INDEX_HTML);
    web.send(200, "text/html", h);
  });
  web.on("/api/stats", HTTP_GET, handleStats);
  web.on("/api/check", HTTP_GET, handleCheck);
  web.on("/api/pause", HTTP_POST, [] {
    if (!requireAuth()) return;
    paused = !paused;
    web.send(200, "application/json", paused ? "{\"paused\":true}" : "{\"paused\":false}");
  });
  web.on("/api/update", HTTP_POST, [] {
    if (!requireAuth()) return;
    bool ok = startBlocklistUpdate();
    web.send(200, "application/json", ok ? "{\"started\":true}" : "{\"started\":false}");
  });
  web.on("/api/autoupdate", HTTP_POST, [] {
    if (!requireAuth()) return;
    autoUpdate = !autoUpdate;
    saveAutoUpdate();
    web.send(200, "application/json", autoUpdate ? "{\"auto\":true}" : "{\"auto\":false}");
  });
  web.on("/api/restart", HTTP_POST, [] {
    if (!requireAuth()) return;
    web.send(200, "application/json", "{\"ok\":true}");
    delay(500); ESP.restart();
  });
  web.on("/wifi", HTTP_GET, [] {
    if (!requireAuth()) return;
    if (!scanOptions.length()) scanNetworks();
    web.send(200, "text/html", wifiForm(false));
  });
  web.on("/rescan", HTTP_GET, [] {
    if (!requireAuth()) return;
    scanNetworks();
    web.sendHeader("Location", "/wifi"); web.send(302);
  });
  web.on("/save", HTTP_POST, [] { if (requireAuth()) handleSave(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUploadData);
  web.onNotFound([] { web.send(404, "text/plain", "not found"); });
  web.begin();
}

static void setupWebPortal() {
  web.on("/", HTTP_GET, [] { web.send(200, "text/html", wifiForm(true)); });
  web.on("/save", HTTP_POST, handleSave);
  web.on("/rescan", HTTP_GET, [] {
    scanNetworks();
    web.sendHeader("Location", "/"); web.send(302);
  });
  // Any other URL (phone captive-portal checks) lands on the setup page
  web.onNotFound([] {
    web.sendHeader("Location", String("http://") + WiFi.softAPIP().toString() + "/");
    web.send(302, "text/plain", "");
  });
  web.begin();
}

// ============================================================ Wi-Fi ======
static void startSetupMode() {
  setupMode = true;
  Serial.println("[setup] starting setup network " SETUP_AP_SSID);
  WiFi.disconnect(true);
  WiFi.mode(WIFI_AP_STA);
  scanNetworks();
  WiFi.softAP(SETUP_AP_SSID, SETUP_AP_PASS);
  delay(200);
  captiveDns.start(53, "*", WiFi.softAPIP());
  setupWebPortal();
  Serial.printf("[setup] join Wi-Fi \"%s\" (password %s), then open http://%s\n",
                SETUP_AP_SSID, SETUP_AP_PASS, WiFi.softAPIP().toString().c_str());
}

static bool connectWiFi() {
  if (!cfg.ssid.length()) return false;
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(HOSTNAME);

  IPAddress ip, gw, mask;
  bool useStatic = cfg.ip.length() && ip.fromString(cfg.ip) &&
                   gw.fromString(cfg.gw) && mask.fromString(cfg.mask);
  if (useStatic) WiFi.config(ip, gw, mask, upstreams[0], upstreams[1]);

  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(cfg.ssid.c_str(), cfg.pass.c_str());
  Serial.printf("[wifi] connecting to \"%s\"", cfg.ssid.c_str());
  uint32_t t0 = millis();
  while (!WiFi.isConnected() && millis() - t0 < WIFI_CONNECT_TIMEOUT_S * 1000UL) {
    updateLed(); delay(100);
    if ((millis() - t0) % 1000 < 100) Serial.print(".");
  }
  Serial.println();
  if (!WiFi.isConnected()) { Serial.println("[wifi] could not connect"); return false; }

  // First time with a fixed IP: learn gateway + mask from DHCP, then restart
  if (cfg.ip.length() && !useStatic) {
    cfg.gw   = WiFi.gatewayIP().toString();
    cfg.mask = WiFi.subnetMask().toString();
    saveSettings();
    Serial.printf("[wifi] learned gateway %s, restarting with fixed IP %s\n",
                  cfg.gw.c_str(), cfg.ip.c_str());
    delay(300);
    ESP.restart();
  }
  Serial.printf("[wifi] connected, IP %s, signal %d dBm\n",
                WiFi.localIP().toString().c_str(), WiFi.RSSI());
  return true;
}

// ============================================================ Button =====
static void pollButton() {
  bool r = digitalRead(PIN_BUTTON);
  uint32_t now = millis();
  if (r != btnRaw) { btnRaw = r; btnChangedAt = now; }
  if (now - btnChangedAt > 40 && r != btnStable) {
    btnStable = r;
    if (btnStable == LOW) { btnDownAt = now; btnLongDone = false; }
    else if (!btnLongDone && now - btnDownAt < 1500 && !setupMode) {
      paused = !paused;
      Serial.printf("[btn] blocking %s\n", paused ? "paused" : "resumed");
    }
  }
  if (btnStable == LOW && !btnLongDone && now - btnDownAt > FORGET_WIFI_HOLD_MS) {
    btnLongDone = true;
    Serial.println("[btn] forgetting Wi-Fi, restarting in setup mode");
    forgetWifi();
    setRgb(0, sc(255), sc(255));
    delay(800);
    ESP.restart();
  }
}

// ============================================================ Arduino =====
void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.printf("\nEspHOLE %s starting\n", FW_VERSION);
  Serial.printf("[hw] PSRAM %s (%u KB free), flash %u MB\n", psramFound() ? "found" : "NOT found",
                (unsigned)(ESP.getFreePsram() / 1024), (unsigned)(ESP.getFlashChipSize() >> 20));
  if (!psramFound()) Serial.println("[hw] tip: Tools > PSRAM > QSPI PSRAM");

  pinMode(PIN_BUTTON, INPUT_PULLUP);
  setRgb(0, 0, 0);

  if (!LittleFS.begin(true)) Serial.println("[fs] LittleFS mount failed (check Partition Scheme)");
  loadSettings();
  loadBlocklist();

  if (!connectWiFi()) { startSetupMode(); return; }

  dnsUdp.begin(DNS_PORT);
  upUdp.begin(UPSTREAM_LOCAL_PORT);
  if (MDNS.begin(HOSTNAME)) MDNS.addService("http", "tcp", 80);
  setupWebNormal();
  Serial.printf("[dns] ready. Dashboard: http://%s.local or http://%s\n",
                HOSTNAME, WiFi.localIP().toString().c_str());

  if (hashCount == 0) {
    Serial.println("[update] no blocklist saved, downloading one now");
    startBlocklistUpdate();
  }
}

void loop() {
  if (setupMode) {
    captiveDns.processNextRequest();
    web.handleClient();
    pollButton();
    updateLed();
    delay(2);
    return;
  }

  for (int i = 0; i < 16 && handleClientPacket(); i++) {}
  for (int i = 0; i < 16 && handleUpstreamPacket(); i++) {}
  web.handleClient();

  static uint32_t lastSweep = 0;
  uint32_t now = millis();
  if (now - lastSweep > 250) { lastSweep = now; sweepTimeouts(); }

  finishDownload();
  // No list yet (first download failed): try again every 10 minutes
  if (hashCount == 0 && !dlRunning && !dlReady && WiFi.isConnected() && now - lastAutoUpdate > 600000UL)
    startBlocklistUpdate();
#if BLOCKLIST_AUTO_UPDATE_HOURS > 0
  if (autoUpdate && WiFi.isConnected() && now - lastAutoUpdate > BLOCKLIST_AUTO_UPDATE_HOURS * 3600000UL)
    startBlocklistUpdate();
#endif

  if (!WiFi.isConnected()) {
    if (wifiLostAt == 0) wifiLostAt = now;
    else if (now - wifiLostAt > 15000) { WiFi.reconnect(); wifiLostAt = now; }
  } else {
    wifiLostAt = 0;
  }

  pollButton();
  updateLed();
  delay(1);
}
