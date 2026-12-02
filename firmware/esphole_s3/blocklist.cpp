// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  blocklist.cpp : the list in memory and in flash, the on-board download,
//  the update schedule and blocklist.bin uploads.
//
//  Memory: one PSRAM area reserved at boot = EHB2 index (64 KB) + LIST_CAP
//  entries. It is reused for every update, so it can never be cut by
//  fragmentation. During a download the DNS task answers from the flash copy.
//
//  Formats: EHB2 (46-bit fingerprints, current) and EHB1 (32-bit FNV hashes,
//  firmware S3-2.x and old uploads; still read, converted at the next update).
// ============================================================================
#include "esphole.h"
#include <WiFiClientSecure.h>
#include <HTTPClient.h>

using core::BUCKETS;

static const char* LIST_PATH = "/blocklist.bin";
static const char* LIST_TMP  = "/blocklist.tmp";
static const char* LIST_UP   = "/blocklist.up";

volatile bool paused = false;

// ------------------------------------------------------------ the list ----
static uint32_t* arena = nullptr;        // [index BUCKETS+1][entries arenaCap]
static uint32_t  arenaCap = 0;
static uint32_t* aIndex() { return arena; }
static uint32_t* aEntries() { return arena + BUCKETS + 1; }

static uint8_t   listFmt = 0;            // 0 none, 1 EHB1, 2 EHB2
static uint32_t  listN = 0;
static bool      inRam = false;          // true: arena holds the list
static bool      fileMode = false;       // true: answer from the flash file
static bool      tempFileMode = false;   // file mode only during a download
static File      listFile;
static bool      uploading = false;     // a blocklist.bin upload is in progress

// ------------------------------------------------------ download state ----
volatile bool     dlBusy = false;        // task running or result waiting
static volatile bool dlRunning = false, dlDone = false, dlFailed = false;
static volatile bool dlForce = false, dlSavedTmp = false;
static volatile uint32_t dlCount = 0, dlRejected = 0, dlLost = 0;
static bool      dlHadList = false;
static uint32_t  dlPrevCount = 0;
static char      dlStatus[96] = "idle";
static uint32_t  lastAttemptMs = 0;
static bool      attemptedOnce = false;
static uint32_t  lastUpdateMs = 0;       // millis() of the last update (before NTP)
static bool      stampPending = false;   // update happened before the clock was known

static void setDl(const char* fmt, ...) {
  char tmp[96];
  va_list ap; va_start(ap, fmt); vsnprintf(tmp, sizeof(tmp), fmt, ap); va_end(ap);
  Lock l;
  strncpy(dlStatus, tmp, sizeof(dlStatus) - 1);
  dlStatus[sizeof(dlStatus) - 1] = 0;
}

// =========================================================== load / save ===
static void closeList() {
  if (listFile) listFile.close();
  fileMode = false; tempFileMode = false; inRam = false;
  listFmt = 0; listN = 0;
}

struct FileInfo { uint8_t fmt; uint32_t n; size_t dataOff; };

static bool readHeader(File& f, FileInfo& fi) {
  uint8_t h[12];
  if (f.read(h, 8) != 8) return false;
  memcpy(&fi.n, h + 4, 4);
  if (memcmp(h, "EHB1", 4) == 0) {
    fi.fmt = 1; fi.dataOff = 8;
    return (size_t)f.size() == 8 + (size_t)fi.n * 4;
  }
  if (memcmp(h, "EHB2", 4) == 0) {
    if (f.read(h + 8, 4) != 4 || h[8] != core::BUCKET_BITS) return false;
    fi.fmt = 2; fi.dataOff = core::EHB2_HEADER;
    return (size_t)f.size() == core::ehb2FileSize(fi.n);
  }
  return false;
}

// Loads LIST_PATH into the PSRAM area (or opens it for flash lookups).
static bool loadFromFile() {
  Lock l;
  closeList();
  File f = LittleFS.open(LIST_PATH, "r");
  if (!f) { Serial.println("[list] no saved blocklist yet"); return false; }
  FileInfo fi;
  if (!readHeader(f, fi)) { Serial.println("[list] bad or incomplete file"); f.close(); return false; }

  if (arena && fi.n <= arenaCap) {
    bool ok;
    if (fi.fmt == 2) {
      ok = f.read((uint8_t*)aIndex(), core::EHB2_INDEX_BYTES) == core::EHB2_INDEX_BYTES &&
           f.read((uint8_t*)aEntries(), (size_t)fi.n * 4) == (size_t)fi.n * 4 &&
           core::ehb2Validate(aIndex(), aEntries(), fi.n);
    } else {
      ok = f.read((uint8_t*)aEntries(), (size_t)fi.n * 4) == (size_t)fi.n * 4;
      for (uint32_t i = 1; ok && i < fi.n; i++) if (aEntries()[i - 1] > aEntries()[i]) ok = false;
    }
    f.close();
    if (!ok) { Serial.println("[list] file failed the checks"); return false; }
    inRam = true;
  } else {
    listFile = f;                                   // too big for RAM: search in flash
    fileMode = true;
  }
  listFmt = fi.fmt; listN = fi.n;
  Serial.printf("[list] %lu domains loaded (%s, %s)\n", (unsigned long)listN,
                listFmt == 2 ? "EHB2" : "EHB1 legacy", inRam ? "PSRAM" : "flash");
  return true;
}

static bool writeListFile(const char* path) {      // writes the arena list
  File f = LittleFS.open(path, "w");
  if (!f) return false;
  bool ok;
  if (listFmt == 2) {
    uint8_t h[12] = { 'E', 'H', 'B', '2', 0, 0, 0, 0, (uint8_t)core::BUCKET_BITS, 0, 0, 0 };
    memcpy(h + 4, &listN, 4);
    ok = f.write(h, 12) == 12 &&
         f.write((const uint8_t*)aIndex(), core::EHB2_INDEX_BYTES) == core::EHB2_INDEX_BYTES &&
         f.write((const uint8_t*)aEntries(), (size_t)listN * 4) == (size_t)listN * 4;
  } else {
    uint8_t h[8] = { 'E', 'H', 'B', '1', 0, 0, 0, 0 };
    memcpy(h + 4, &listN, 4);
    ok = f.write(h, 8) == 8 && f.write((const uint8_t*)aEntries(), (size_t)listN * 4) == (size_t)listN * 4;
  }
  f.close();
  if (!ok) LittleFS.remove(path);
  return ok;
}

static size_t fsFree() {
  size_t t = LittleFS.totalBytes(), u = LittleFS.usedBytes();
  return t > u ? t - u : 0;
}

void listInit() {
  if (psramFound()) {
    for (uint32_t cap = LIST_CAP; cap >= 100000 && !arena; cap -= 20000) {
      arena = (uint32_t*)ps_malloc(core::EHB2_INDEX_BYTES + (size_t)cap * 4);
      if (arena) arenaCap = cap;
    }
  }
  Serial.printf("[mem] list area: %lu domains (%lu KB) in PSRAM\n",
                (unsigned long)arenaCap, (unsigned long)((core::EHB2_INDEX_BYTES + arenaCap * 4) / 1024));
  LittleFS.remove(LIST_TMP);                         // leftovers of an interrupted update
  LittleFS.remove(LIST_UP);
  loadFromFile();
}

// ============================================================== lookups ===
static bool fileU32(size_t off, uint32_t& v) {
  return listFile.seek(off) && listFile.read((uint8_t*)&v, 4) == 4;
}

static bool hasKey(uint64_t key) {
  if (inRam) {
    core::ListView v{ aIndex(), aEntries(), listN };
    return core::listHasKey(v, key);
  }
  if (!fileMode) return false;
  uint32_t b = core::keyBucket(key), lo, hi, want = core::keyLow(key);
  if (!fileU32(core::EHB2_HEADER + (size_t)b * 4, lo) || !fileU32(core::EHB2_HEADER + (size_t)(b + 1) * 4, hi)) return false;
  if (hi > listN || lo > hi) return false;
  const size_t base = core::EHB2_HEADER + core::EHB2_INDEX_BYTES;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1), x;
    if (!fileU32(base + (size_t)mid * 4, x)) return false;
    if (x == want) return true;
    if (x < want) lo = mid + 1; else hi = mid;
  }
  return false;
}

static bool hasHash32(uint32_t h) {
  if (inRam) {
    core::ListView v{ nullptr, aEntries(), listN };
    return core::listHasHash32(v, h);
  }
  if (!fileMode) return false;
  uint32_t lo = 0, hi = listN;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1), x;
    if (!fileU32(8 + (size_t)mid * 4, x)) return false;
    if (x == h) return true;
    if (x < h) lo = mid + 1; else hi = mid;
  }
  return false;
}

bool listContains(const char* name) {
  if (!listN || !*name) return false;
  const char* p = name;
  const size_t total = strlen(name);
  while (true) {
    size_t n = total - (size_t)(p - name);
    bool hit = listFmt == 2 ? hasKey(core::domainKey(p, n)) : hasHash32(core::fnv1a32(p, n));
    if (hit) return true;
    if (!BLOCK_SUBDOMAINS) return false;
    const char* dot = strchr(p, '.');
    if (!dot) return false;
    p = dot + 1;
    if (!strchr(p, '.')) return false;              // never test a bare TLD like "com"
  }
}

int blockDecision(const char* name) {
  int u = userListMatch(name);
  if (u == USER_ALLOW) return DEC_ALLOW_USER;
  if (u == USER_BLOCK) return DEC_BLOCK_USER;
  for (size_t i = 0; i < sizeof(ALLOWLIST) / sizeof(ALLOWLIST[0]); i++)
    if (core::domainMatch(name, ALLOWLIST[i])) return DEC_ALLOW;
  return listContains(name) ? DEC_BLOCK_LIST : DEC_ALLOW;
}

uint32_t listCount() { return listN; }

// =========================================================== download ===
struct PassCtx { core::Builder* b; int pass; uint32_t domains; };

static void onDomain(void* ctx, const char* d, size_t n) {
  PassCtx* c = (PassCtx*)ctx;
  for (size_t i = 0; i < sizeof(ALLOWLIST) / sizeof(ALLOWLIST[0]); i++)
    if (core::domainMatch(d, ALLOWLIST[i])) return;
  uint64_t k = core::domainKey(d, n);
  if (c->pass == 1) c->b->count(k); else c->b->place(k);
  c->domains++;
}

// Streams one list and feeds every domain to onDomain. false = failed.
static bool fetchSource(const char* url, PassCtx& ctx) {
  WiFiClientSecure tls;
  tls.setInsecure();                 // public lists only; nothing secret is sent
  HTTPClient http;
  http.useHTTP10(true);              // no chunked encoding
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  http.setTimeout(15000);
  http.setUserAgent("EspHOLE/" FW_VERSION);
  if (!http.begin(tls, url)) { setDl("bad URL: %s", url); return false; }
  int code = http.GET();
  if (code != HTTP_CODE_OK) { setDl("HTTP error %d", code); http.end(); return false; }
  int expected = http.getSize();
  size_t got = 0;
  auto* s = http.getStreamPtr();
  static char line[512];
  size_t ll = 0;
  static uint8_t chunk[1024];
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
      if (ch == '\n') { line[ll] = 0; core::parseListLine(line, onDomain, &ctx); ll = 0; }
      else if (ll < sizeof(line) - 1) line[ll++] = ch;
    }
  }
  if (ll) { line[ll] = 0; core::parseListLine(line, onDomain, &ctx); }
  http.end();
  if (expected > 0 && got < (size_t)expected) { setDl("download cut off (%u of %d bytes)", (unsigned)got, expected); return false; }
  return true;
}

static void finishTask(const char* msg) {
  if (msg) setDl("%s", msg);
  dlFailed = true;
  dlRunning = false;
  vTaskDelete(nullptr);
}

static bool runPass(core::Builder& b, int pass, int passes) {
  const size_t nSrc = sizeof(BLOCKLIST_SOURCES) / sizeof(BLOCKLIST_SOURCES[0]);
  for (size_t i = 0; i < nSrc; i++) {
    setDl("pass %d of %d: downloading list %u of %u", pass, passes, (unsigned)(i + 1), (unsigned)nSrc);
    PassCtx ctx{ &b, pass == 1 ? 1 : 2, 0 };
    Serial.printf("[update] pass %d: %s\n", pass, BLOCKLIST_SOURCES[i]);
    if (!fetchSource(BLOCKLIST_SOURCES[i], ctx)) {
      Serial.printf("[update] list %u failed: %s\n", (unsigned)(i + 1), dlStatus);
      return false;
    }
    Serial.printf("[update]   %lu domains\n", (unsigned long)ctx.domains);
  }
  return true;
}

static void downloadTask(void*) {
  LittleFS.remove(LIST_TMP);
  uint32_t* fill = (uint32_t*)ps_malloc(BUCKETS * 4);
  uint32_t* raw  = (uint32_t*)ps_malloc(BUCKETS * 4);
  if (!fill || !raw) { free(fill); free(raw); finishTask("not enough memory"); return; }

  core::Builder b;
  b.init(aIndex(), fill, raw, aEntries(), arenaCap);
  bool ok = runPass(b, 1, 2);
  if (ok) { b.beginPlace(); ok = runPass(b, 2, 2); }
  uint32_t n = 0;
  if (ok) {
    n = b.finish();
    if (b.needsRetry()) {                       // many duplicates: refine and place once more
      Serial.printf("[update] %lu domains did not fit, refining\n", (unsigned long)b.lost());
      b.beginRetry();
      ok = runPass(b, 3, 3);
      if (ok) n = b.finish();
    }
  }
  free(fill); free(raw);
  if (!ok) {
    char m[160];
    snprintf(m, sizeof(m), "update failed (%.100s), old list kept", dlStatus);
    finishTask(m);
    return;
  }

  // Safety check: much smaller than before = probably a broken source
  if (dlHadList && !dlForce && (uint64_t)n * 2 < dlPrevCount) {
    dlRejected = n;
    char m[96];
    snprintf(m, sizeof(m), "new list has only %lu domains (current %lu): kept the current list",
             (unsigned long)n, (unsigned long)dlPrevCount);
    finishTask(m);
    return;
  }
  dlRejected = 0;
  dlLost = b.lost();

  // Save next to the old copy when there is room, otherwise loop() replaces it
  bool saved = false;
  if (fsFree() >= core::ehb2FileSize(n) + 16 * 1024) {
    setDl("saving");
    File f = LittleFS.open(LIST_TMP, "w");
    if (f) {
      uint8_t h[12] = { 'E', 'H', 'B', '2', 0, 0, 0, 0, (uint8_t)core::BUCKET_BITS, 0, 0, 0 };
      memcpy(h + 4, &n, 4);
      saved = f.write(h, 12) == 12 &&
              f.write((const uint8_t*)aIndex(), core::EHB2_INDEX_BYTES) == core::EHB2_INDEX_BYTES &&
              f.write((const uint8_t*)aEntries(), (size_t)n * 4) == (size_t)n * 4;
      f.close();
    }
    if (!saved) LittleFS.remove(LIST_TMP);
  }
  dlCount = n; dlSavedTmp = saved;
  if (dlLost) setDl("updated, %lu domains (limit %lu reached, %lu skipped)", (unsigned long)n, (unsigned long)arenaCap, (unsigned long)dlLost);
  else setDl("updated, %lu domains", (unsigned long)n);
  dlDone = true;
  dlRunning = false;
  vTaskDelete(nullptr);
}

static bool flashCopyMatches() {
  File f = LittleFS.open(LIST_PATH, "r");
  FileInfo fi;
  bool good = f && readHeader(f, fi) && fi.n == listN && fi.fmt == listFmt;
  if (f) f.close();
  return good;
}

bool listStartUpdate(bool force) {
  if (dlBusy || uploading || !WiFi.isConnected() || !arena) return false;
  // Make sure a flash copy exists. Writing it takes seconds, so it is done
  // without the lock: the DNS task only reads the PSRAM list meanwhile, and
  // only loop() (this thread) ever changes the list.
  if (inRam && !flashCopyMatches() && fsFree() >= core::ehb2FileSize(listN) + 16 * 1024)
    writeListFile(LIST_PATH);
  Lock l;
  lastAttemptMs = millis(); attemptedOnce = true;
  dlForce = force;
  dlPrevCount = listN;
  dlHadList = listN > 0;
  // The PSRAM area is about to be reused: answer from the flash copy meanwhile.
  if (inRam) {
    bool good = flashCopyMatches();
    if (good) {
      listFile = LittleFS.open(LIST_PATH, "r");
      good = (bool)listFile;
    }
    if (good) { inRam = false; fileMode = true; tempFileMode = true; }
    else {
      Serial.println("[update] no flash copy: blocking pauses during the download");
      inRam = false; listN = 0; listFmt = 0; dlHadList = false;
    }
  }
  dlRunning = true; dlBusy = true; dlDone = false; dlFailed = false;
  strcpy(dlStatus, "starting");
  if (xTaskCreatePinnedToCore(downloadTask, "listdl", 16384, nullptr, 1, nullptr, 0) != pdPASS) {
    dlRunning = false; dlBusy = false;
    strcpy(dlStatus, "could not start the download task");
    loadFromFile();
    return false;
  }
  return true;
}

// Called from loop(): applies a finished download.
static void finishDownload() {
  if (dlRunning || (!dlDone && !dlFailed)) return;
  if (dlFailed) {
    Lock l;
    dlFailed = false; dlBusy = false; dlForce = false;
    loadFromFile();                                // old list back into PSRAM
    return;
  }
  bool saved = false, writeLater = false;
  {
    Lock l;                                        // switch to the new list (fast)
    dlDone = false; dlBusy = false; dlForce = false;
    if (listFile) listFile.close();
    fileMode = false; tempFileMode = false;
    listFmt = 2; listN = dlCount; inRam = true;
    if (cfg.listFromUpload) { cfg.listFromUpload = false; saveListSource(); }
    if (dlSavedTmp && LittleFS.exists(LIST_TMP)) {
      LittleFS.remove(LIST_PATH);
      saved = LittleFS.rename(LIST_TMP, LIST_PATH);
    } else {
      Serial.println("[update] not enough flash for two copies: replacing the old one");
      LittleFS.remove(LIST_TMP);
      LittleFS.remove(LIST_PATH);
      writeLater = true;
    }
  }
  if (writeLater) saved = writeListFile(LIST_PATH);  // seconds: done without the lock
  Lock l;
  if (!saved) setDl("updated, %lu domains (could not save to flash: lost on restart)", (unsigned long)listN);
  lastUpdateMs = millis();
  uint32_t now = utcNow();
  if (now) { cfg.lastUpdate = now; saveLastUpdate(); stampPending = false; }
  else stampPending = true;
  Serial.printf("[update] new blocklist active: %lu domains\n", (unsigned long)listN);
}

// ============================================================ schedule ===
static uint32_t nextUpdateUtc(uint32_t now) {
  if (!cfg.autoUpdate || BLOCKLIST_AUTO_UPDATE_HOURS == 0 || !now) return 0;
  int32_t tz = -cfg.tzOffsetMin * 60;                       // local = utc + tz
  uint32_t earliest = cfg.lastUpdate ? cfg.lastUpdate + BLOCKLIST_AUTO_UPDATE_HOURS * 3600UL : now;
  if (earliest < now) earliest = now;
  int64_t local = (int64_t)earliest + tz;
  int64_t day = local - (local % 86400);
  int64_t at = day + UPDATE_HOUR * 3600;
  if (at < local) at += 86400;
  return (uint32_t)(at - tz);
}

void listTick() {
  finishDownload();
  if (dlBusy || !WiFi.isConnected() || !arena) return;
  uint32_t ms = millis();
  uint32_t now = utcNow();

  if (stampPending && now) {                                 // clock arrived after an update
    cfg.lastUpdate = now - (ms - lastUpdateMs) / 1000;
    saveLastUpdate();
    stampPending = false;
  }
  bool retryOk = !attemptedOnce || ms - lastAttemptMs > 10UL * 60UL * 1000UL;

  if (listN == 0) {                                          // no list at all
    if (retryOk && ms > 15000) listStartUpdate(false);
    return;
  }
  if (!cfg.autoUpdate || BLOCKLIST_AUTO_UPDATE_HOURS == 0) return;
  if (listFmt == 1 && !cfg.listFromUpload && retryOk && ms > 120000) {   // convert an old EHB1 list
    listStartUpdate(false);
    return;
  }
  bool due;
  if (now) {
    uint32_t interval = BLOCKLIST_AUTO_UPDATE_HOURS * 3600UL;
    uint32_t age = cfg.lastUpdate ? now - cfg.lastUpdate : 0xFFFFFFFFu;
    int32_t localHour = (int32_t)(((int64_t)now - cfg.tzOffsetMin * 60) / 3600 % 24);
    due = (age >= interval && localHour == UPDATE_HOUR) ||
          (age != 0xFFFFFFFFu && age >= interval + 86400UL) ||
          (age == 0xFFFFFFFFu && ms > 30UL * 60UL * 1000UL);         // never updated: after 30 min
  } else {
    due = ms - lastUpdateMs > BLOCKLIST_AUTO_UPDATE_HOURS * 3600000UL && ms > 3600000UL;
  }
  if (due && (!attemptedOnce || ms - lastAttemptMs > 3600000UL)) listStartUpdate(false);
}

void listStatusJson(String& j) {
  uint32_t now = utcNow();
  j += ",\"listSize\":"; j += listN;
  j += ",\"listCap\":";  j += arenaCap;
  j += ",\"listFmt\":";  j += listFmt;
  j += ",\"listStore\":\""; j += fileMode ? (tempFileMode ? "flash, updating" : "flash") : (inRam ? "PSRAM" : "none"); j += "\"";
  j += ",\"listFrom\":\""; j += cfg.listFromUpload ? "upload" : "online"; j += "\"";
  j += ",\"lastUpdate\":"; j += cfg.lastUpdate;
  j += ",\"nextUpdate\":"; j += nextUpdateUtc(now);
  j += ",\"dl\":";       jsonEscapeTo(j, dlStatus);
  j += ",\"dlBusy\":";   j += dlBusy ? "true" : "false";
  j += ",\"rejected\":"; j += (uint32_t)dlRejected;
  j += ",\"auto\":";     j += cfg.autoUpdate ? "true" : "false";
  j += ",\"autoHours\":"; j += (uint32_t)BLOCKLIST_AUTO_UPDATE_HOURS;
  j += ",\"updateHour\":"; j += (uint32_t)UPDATE_HOUR;
  j += ",\"userAllow\":"; j += userListCount(true);
  j += ",\"userBlock\":"; j += userListCount(false);
  j += ",\"paused\":";   j += paused ? "true" : "false";
}

// ============================================================= upload ===
static File upFile;
static bool upKeptInRam = false;

bool listUploadBegin(String& err) {
  Lock l;
  if (dlBusy) { err = "a list download is running, try again in a minute"; return false; }
  uploading = true;
  LittleFS.remove(LIST_UP);
  // Make room: the flash copy goes, the PSRAM copy keeps blocking meanwhile.
  upKeptInRam = inRam;
  if (inRam) LittleFS.remove(LIST_PATH);
  else { closeList(); LittleFS.remove(LIST_PATH); }
  upFile = LittleFS.open(LIST_UP, "w");
  if (!upFile) {
    err = "cannot write to flash";
    if (upKeptInRam && inRam) writeListFile(LIST_PATH);
    uploading = false;
    return false;
  }
  return true;
}

bool listUploadWrite(const uint8_t* data, size_t len) {
  return upFile && upFile.write(data, len) == len;
}

// Streams through the uploaded file and checks it completely.
static bool validateUpload(FileInfo& fi) {
  File f = LittleFS.open(LIST_UP, "r");
  if (!f) return false;
  bool ok = readHeader(f, fi) && fi.n > 0 && fi.n <= (arena ? arenaCap : 1000000);
  uint32_t* idx = nullptr;
  if (ok && fi.fmt == 2) {
    idx = (uint32_t*)ps_malloc(core::EHB2_INDEX_BYTES);
    ok = idx && f.read((uint8_t*)idx, core::EHB2_INDEX_BYTES) == core::EHB2_INDEX_BYTES &&
         idx[0] == 0 && idx[BUCKETS] == fi.n;
    for (uint32_t b = 0; ok && b < BUCKETS; b++) if (idx[b] > idx[b + 1]) ok = false;
  }
  uint32_t prev = 0, b = 0;
  static uint32_t buf[256];
  for (uint32_t i = 0; ok && i < fi.n; ) {
    uint32_t want = fi.n - i > 256 ? 256 : fi.n - i;
    if (f.read((uint8_t*)buf, want * 4) != want * 4) { ok = false; break; }
    for (uint32_t k = 0; k < want; k++, i++) {
      uint32_t x = buf[k];
      if (fi.fmt == 2) {
        while (b < BUCKETS && idx[b + 1] <= i) b++;       // bucket of entry i
        bool first = idx[b] == i;
        if (!first && x <= prev) { ok = false; break; }
      } else if (i && x < prev) { ok = false; break; }
      prev = x;
    }
  }
  free(idx);
  f.close();
  return ok;
}

bool listUploadEnd(bool aborted, String& msg) {
  if (upFile) upFile.close();
  FileInfo fi;
  bool ok = !aborted && validateUpload(fi);
  Lock l;
  uploading = false;
  if (!ok) {
    LittleFS.remove(LIST_UP);
    if (upKeptInRam && inRam) writeListFile(LIST_PATH);     // put the flash copy back
    else loadFromFile();
    msg = aborted ? "upload cancelled" : "not a valid blocklist.bin (or too big)";
    return false;
  }
  LittleFS.remove(LIST_PATH);
  LittleFS.rename(LIST_UP, LIST_PATH);
  if (!loadFromFile()) { msg = "could not load the uploaded list"; return false; }
  cfg.listFromUpload = true; saveListSource();
  cfg.autoUpdate = false; saveAutoUpdate();                 // keep the user's own list
  uint32_t now = utcNow();
  if (now) { cfg.lastUpdate = now; saveLastUpdate(); }
  char m[220];
  snprintf(m, sizeof(m), "Blocklist loaded: %lu domains%s. Weekly auto-update is now OFF so your list is kept.",
           (unsigned long)listN, fi.fmt == 1 ? " (old format: works, but please rebuild with the new gen_blocklist.py)" : "");
  msg = m;
  setDl("your uploaded list, %lu domains", (unsigned long)listN);
  return true;
}
