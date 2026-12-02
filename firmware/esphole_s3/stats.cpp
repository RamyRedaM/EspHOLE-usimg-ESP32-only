// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// stats.cpp : counters, 1 h / 24 h charts, top lists, devices, query log.
// All functions except statsInit / historySave / historyRestore expect the
// caller to hold the Lock.
#include "esphole.h"
#include <esp_timer.h>

Stats    st = {};
float    avgUpMs = 0;
uint32_t maxUpMs = 0;

struct Bucket { uint32_t q, b; };
static Bucket   hist1m[60];          // last hour, 1-minute buckets
static Bucket   hist5m[288];         // last 24 hours, 5-minute buckets
static uint32_t cur1m = 0, cur5m = 0;

struct TopEnt { uint32_t h, n; char name[48]; };
static const int TOP_K = 128;
static TopEnt topBlocked[TOP_K], topAllowed[TOP_K];

struct DnsClient { IPAddress ip; uint32_t q, b, last; bool used; };
static const int CLIENT_K = 32;
static DnsClient clients[CLIENT_K];

struct LogEnt { uint32_t t; IPAddress ip; uint16_t type; uint8_t action; bool byUser; char name[49]; };
static const int LOG_N = 50;
static LogEnt qlog[LOG_N];
static uint8_t logHead = 0, logCount = 0;

static uint32_t typeA = 0, typeAAAA = 0, typeHTTPS = 0, typePTR = 0, typeOther = 0;

uint32_t uptimeSec() { return (uint32_t)(esp_timer_get_time() / 1000000ULL); }

void statsInit() { Lock l; statsAdvance(); }

void statsAdvance() {
  uint32_t m1 = (uint32_t)(esp_timer_get_time() / 60000000ULL);
  uint32_t m5 = m1 / 5;
  if (m1 - cur1m >= 60) { memset(hist1m, 0, sizeof(hist1m)); cur1m = m1; }
  while (cur1m < m1) { cur1m++; hist1m[cur1m % 60] = { 0, 0 }; }
  if (m5 - cur5m >= 288) { memset(hist5m, 0, sizeof(hist5m)); cur5m = m5; }
  while (cur5m < m5) { cur5m++; hist5m[cur5m % 288] = { 0, 0 }; }
}

static void cleanName(char* dst, const char* src, size_t max) {
  size_t i = 0;
  for (; src[i] && i < max - 1; i++) {
    char c = src[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
    dst[i] = ok ? c : '?';
  }
  dst[i] = 0;
}

// "Space-saving" top list: keeps the most frequent names in fixed memory
static void topAdd(TopEnt* t, const char* name) {
  uint32_t h = core::fnv1a32(name, strlen(name));
  int minI = 0;
  for (int i = 0; i < TOP_K; i++) {
    if (t[i].n && t[i].h == h) { t[i].n++; return; }
    if (t[i].n < t[minI].n) minI = i;
  }
  TopEnt& e = t[minI];
  e.n = e.n ? e.n + 1 : 1;
  e.h = h;
  cleanName(e.name, name, sizeof(e.name));
}

static void clientAdd(const IPAddress& ip, bool blocked) {
  int idx = -1, freeI = -1, oldest = -1;
  for (int i = 0; i < CLIENT_K; i++) {
    if (!clients[i].used) { if (freeI < 0) freeI = i; continue; }
    if (clients[i].ip == ip) { idx = i; break; }
    if (oldest < 0 || clients[i].last < clients[oldest].last) oldest = i;
  }
  if (idx < 0) {
    idx = freeI >= 0 ? freeI : oldest;
    clients[idx].ip = ip; clients[idx].q = 0; clients[idx].b = 0; clients[idx].used = true;
  }
  clients[idx].q++;
  if (blocked) clients[idx].b++;
  clients[idx].last = uptimeSec();
}

void statQuery(const char* name, const IPAddress& ip, uint16_t qtype, uint8_t action, bool allowedByUser) {
  const bool blocked = action == ACT_BLOCK_LIST || action == ACT_BLOCK_USER;
  statsAdvance();
  st.queries++;
  if (blocked) st.blocked++;
  if (action == ACT_BLOCK_USER) st.blockedUser++;
  if (allowedByUser) st.allowedUser++;
  if (action == ACT_CACHE) st.cached++;
  hist1m[cur1m % 60].q++;  hist5m[cur5m % 288].q++;
  if (blocked) { hist1m[cur1m % 60].b++; hist5m[cur5m % 288].b++; }

  switch (qtype) {
    case 1:  typeA++; break;
    case 28: typeAAAA++; break;
    case 65: typeHTTPS++; break;
    case 12: typePTR++; break;
    default: typeOther++; break;
  }
  clientAdd(ip, blocked);
  if (!name || !*name) return;
  if (qtype != 12) topAdd(blocked ? topBlocked : topAllowed, name);   // skip reverse lookups

  LogEnt& e = qlog[logHead];
  e.t = uptimeSec(); e.ip = ip; e.type = qtype; e.action = action; e.byUser = allowedByUser;
  cleanName(e.name, name, sizeof(e.name));
  logHead = (logHead + 1) % LOG_N;
  if (logCount < LOG_N) logCount++;
}

void statAnswer(uint32_t ms) {
  st.answered++;
  avgUpMs = avgUpMs == 0 ? ms : avgUpMs * 0.95f + ms * 0.05f;
  if (ms > maxUpMs) maxUpMs = ms;
}

void statsReset() {
  {
    Lock l;
    memset(hist1m, 0, sizeof(hist1m)); memset(hist5m, 0, sizeof(hist5m));
    memset(topBlocked, 0, sizeof(topBlocked)); memset(topAllowed, 0, sizeof(topAllowed));
    for (auto& c : clients) c.used = false;
    logHead = logCount = 0;
    typeA = typeAAAA = typeHTTPS = typePTR = typeOther = 0;
    avgUpMs = 0; maxUpMs = 0;
    lifeQ0 = 0; lifeB0 = 0;
    st = {};
  }
  saveLifetime();
  LittleFS.remove("/hist.bin");
}

// ----------------------------------------------------------- JSON ------
static void jsonU64(String& j, uint64_t v) { char b[24]; snprintf(b, sizeof(b), "%llu", (unsigned long long)v); j += b; }

void statsJson(String& j) {
  statsAdvance();
  uint32_t up = uptimeSec(), active = 0;
  for (auto& c : clients) if (c.used && up - c.last < 86400) active++;
  const Bucket& lastMin = hist1m[(cur1m + 59) % 60];        // previous full minute
  j += "\"queries\":";   j += st.queries;
  j += ",\"blocked\":";  j += st.blocked;
  j += ",\"blockedUser\":"; j += st.blockedUser;
  j += ",\"allowedUser\":"; j += st.allowedUser;
  j += ",\"forwarded\":"; j += st.forwarded;
  j += ",\"answered\":"; j += st.answered;
  j += ",\"cached\":";   j += st.cached;
  j += ",\"timeouts\":"; j += st.timeouts;
  j += ",\"evicted\":";  j += st.evicted;
  j += ",\"refused\":";  j += st.refused;
  j += ",\"malformed\":"; j += st.malformed;
  j += ",\"servfail\":"; j += st.servfail;
  j += ",\"lifeQ\":";    jsonU64(j, lifeQ0 + st.queries);
  j += ",\"lifeB\":";    jsonU64(j, lifeB0 + st.blocked);
  j += ",\"qpm\":";      j += lastMin.q;
  j += ",\"bpm\":";      j += lastMin.b;
  j += ",\"clients\":";  j += active;
  j += ",\"avgMs\":";    j += (uint32_t)(avgUpMs + 0.5f);
  j += ",\"maxMs\":";    j += maxUpMs;
  j += ",\"uptime\":";   j += up;
}

static void topJson(String& j, const TopEnt* t, int n) {
  bool used[TOP_K] = { false };
  j += "[";
  for (int k = 0; k < n; k++) {
    int best = -1;
    for (int i = 0; i < TOP_K; i++)
      if (!used[i] && t[i].n && (best < 0 || t[i].n > t[best].n)) best = i;
    if (best < 0) break;
    used[best] = true;
    if (k) j += ",";
    j += "[\""; j += t[best].name; j += "\","; j += t[best].n; j += "]";
  }
  j += "]";
}

void detailsJson(String& j) {
  statsAdvance();
  j += "{\"m1\":[";
  for (int i = 0; i < 60; i++) {
    const Bucket& b = hist1m[(cur1m + 1 + i) % 60];
    if (i) j += ",";
    j += "["; j += b.q; j += ","; j += b.b; j += "]";
  }
  j += "],\"m5\":[";
  for (int i = 0; i < 288; i++) {
    const Bucket& b = hist5m[(cur5m + 1 + i) % 288];
    if (i) j += ",";
    j += "["; j += b.q; j += ","; j += b.b; j += "]";
  }
  j += "],\"types\":{\"A\":"; j += typeA; j += ",\"AAAA\":"; j += typeAAAA;
  j += ",\"HTTPS\":"; j += typeHTTPS; j += ",\"PTR\":"; j += typePTR; j += ",\"other\":"; j += typeOther;
  j += "},\"topBlocked\":"; topJson(j, topBlocked, 10);
  j += ",\"topAllowed\":";  topJson(j, topAllowed, 10);

  j += ",\"clients\":[";
  bool used[CLIENT_K] = { false };
  for (int k = 0; k < 12; k++) {
    int best = -1;
    for (int i = 0; i < CLIENT_K; i++)
      if (!used[i] && clients[i].used && (best < 0 || clients[i].q > clients[best].q)) best = i;
    if (best < 0) break;
    used[best] = true;
    if (k) j += ",";
    j += "[\""; j += clients[best].ip.toString(); j += "\",";
    jsonEscapeTo(j, nameFor(clients[best].ip)); j += ",";
    j += clients[best].q; j += ","; j += clients[best].b; j += "]";
  }
  uint32_t up = uptimeSec();
  j += "],\"log\":[";
  for (int i = 0; i < logCount; i++) {
    const LogEnt& e = qlog[(logHead - 1 - i + LOG_N) % LOG_N];
    if (i) j += ",";
    j += "["; j += up - e.t; j += ",\""; j += e.ip.toString(); j += "\",";
    jsonEscapeTo(j, nameFor(e.ip)); j += ",";
    j += e.type; j += ","; j += e.action; j += ","; j += e.byUser ? 1 : 0;
    j += ",\""; j += e.name; j += "\"]";
  }
  j += "]";
}

// -------------------------------------------- Chart history in flash ----
// /hist.bin: "EHH1" | u32 utc5 (5-minute slot of the newest bucket) | 288 x {q,b}
static const char* HIST_PATH = "/hist.bin";
static bool histRestored = false;      // never save before the old file was merged

void historySave() {
  uint32_t now = utcNow();
  if (!now || !histRestored) return;
  static Bucket copy[288];
  {
    Lock l;
    statsAdvance();
    for (int i = 0; i < 288; i++) copy[i] = hist5m[(cur5m + 1 + i) % 288];   // oldest -> newest
  }
  File f = LittleFS.open(HIST_PATH, "w");
  if (!f) return;
  uint32_t slot = now / 300;
  f.write((const uint8_t*)"EHH1", 4);
  f.write((const uint8_t*)&slot, 4);
  f.write((const uint8_t*)copy, sizeof(copy));
  f.close();
}

void historyRestore() {
  uint32_t now = utcNow();
  if (!now || histRestored) return;
  histRestored = true;
  File f = LittleFS.open(HIST_PATH, "r");
  if (!f) return;
  static Bucket saved[288];
  char magic[4]; uint32_t slot = 0;
  bool ok = f.read((uint8_t*)magic, 4) == 4 && memcmp(magic, "EHH1", 4) == 0 &&
            f.read((uint8_t*)&slot, 4) == 4 && f.read((uint8_t*)saved, sizeof(saved)) == sizeof(saved);
  f.close();
  if (!ok) return;
  uint32_t nowSlot = now / 300;
  if (nowSlot < slot || nowSlot - slot >= 288) return;          // too old (or clock went back)
  uint32_t delta = nowSlot - slot;
  Lock l;
  statsAdvance();
  for (uint32_t i = 0; i < 288; i++) {
    uint32_t age = (287 - i) + delta;                           // in 5-minute steps
    if (age >= 288) continue;                                   // older than 24 h
    Bucket& dst = hist5m[(cur5m % 288 + 288 - age) % 288];
    dst.q += saved[i].q; dst.b += saved[i].b;
  }
  Serial.printf("[stats] restored the 24 h chart (saved %lu min ago)\n", (unsigned long)(delta * 5));
}
