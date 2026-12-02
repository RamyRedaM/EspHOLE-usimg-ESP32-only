// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  net_dns.cpp : the DNS server.
//
//  async_udp task (from the core)    our DNS task (core 0, priority 4)
//  ---------------------------       ----------------------------------
//  packet in -> copy into a free     takes ready packets one by one, under
//  pool slot -> "ready" queue        the Lock: block / cache / forward / relay
//
//  The web server and everything else run in loop() on core 1, so a busy
//  dashboard can no longer delay or lose DNS packets (the old design had a
//  6-packet socket queue and one shared loop).
// ============================================================================
#include "esphole.h"
#include <AsyncUDP.h>

static const int      POOL_N = 48;
static const size_t   PKT_BUF = 1500;
static const int      PENDING_N = 256;
static const uint32_t PENDING_TIMEOUT_MS = 2500;
static const uint32_t PRIMARY_RETRY_MS = 10UL * 60UL * 1000UL;

struct Pkt { IPAddress ip; uint16_t port, len; uint8_t src; uint8_t data[PKT_BUF]; };
enum { SRC_CLIENT = 0, SRC_UPSTREAM = 1 };
static Pkt*          pool = nullptr;
static QueueHandle_t freeQ = nullptr, readyQ = nullptr;
static AsyncUDP      dnsSrv, upSock;
static uint32_t poolDrops = 0;               // written by async_udp, read by loop
static bool          running = false;

static IPAddress upstreams[2] = { IPAddress(UPSTREAM_DNS_1), IPAddress(UPSTREAM_DNS_2) };
static uint8_t  upIdx = 0, consecutiveTimeouts = 0;
static uint32_t switchedAt = 0;

struct Pending {
  bool used; uint8_t up; uint16_t origId, newId, qtype, cport;
  IPAddress client; uint32_t t; uint64_t key;
};
static Pending* pend = nullptr;

static core::DnsCache cache;
static bool cacheReady = false;
static uint8_t outBuf[PKT_BUF];               // DNS task only

// Network facts refreshed every minute (DNS task)
static IPAddress gateway;
static uint8_t   v6prefix[2 * 8];
static int       v6prefixCount = 0;

// Device-name lookups (PTR to the router)
struct PtrInFlight { bool used; uint16_t id; IPAddress ip; uint32_t t; };
static PtrInFlight ptrNow = {};
static IPAddress ptrQueue[8];
static uint8_t ptrHead = 0, ptrTail = 0;
struct Tried { IPAddress ip; uint32_t t; bool used; };
static Tried ptrTried[32];

// ------------------------------------------------------ receive path ----
static void enqueue(AsyncUDPPacket& p, uint8_t src) {        // async_udp task
  uint8_t i;
  if (xQueueReceive(freeQ, &i, 0) != pdTRUE) { __atomic_add_fetch(&poolDrops, 1, __ATOMIC_RELAXED); return; }
  Pkt& k = pool[i];
  size_t n = p.length();
  if (n > PKT_BUF) {                                         // never pass on a cut packet
    xQueueSend(freeQ, &i, 0);
    __atomic_add_fetch(&poolDrops, 1, __ATOMIC_RELAXED);
    return;
  }
  memcpy(k.data, p.data(), n);
  k.len = (uint16_t)n;
  k.ip = p.isIPv6() ? p.remoteIPv6() : p.remoteIP();
  k.port = p.remotePort();
  k.src = src;
  if (xQueueSend(readyQ, &i, 0) != pdTRUE) { xQueueSend(freeQ, &i, 0); __atomic_add_fetch(&poolDrops, 1, __ATOMIC_RELAXED); }
}

static bool isLan(const IPAddress& ip) {
  if (ip.type() == IPv4) {
    uint8_t b[4] = { ip[0], ip[1], ip[2], ip[3] };
    return core::isLanV4(b);
  }
  uint8_t b[16];
  for (int i = 0; i < 16; i++) b[i] = ip[i];
  return core::isLanV6(b, v6prefix, v6prefixCount);
}

// ------------------------------------------------------ device names ----
static void ptrRequest(const IPAddress& ip) {
  if (ip.type() != IPv4 || nameKnown(ip)) return;
  uint32_t now = millis();
  int freeI = -1, oldest = 0;
  for (int i = 0; i < 32; i++) {
    if (ptrTried[i].used && ptrTried[i].ip == ip) {
      if (now - ptrTried[i].t < 3600000UL) return;            // asked less than 1 h ago
      ptrTried[i].t = now; freeI = -2; break;
    }
    if (!ptrTried[i].used && freeI == -1) freeI = i;
    if (ptrTried[i].t < ptrTried[oldest].t) oldest = i;
  }
  if (freeI != -2) {
    int k = freeI >= 0 ? freeI : oldest;
    ptrTried[k] = { ip, now, true };
  }
  uint8_t next = (ptrTail + 1) % 8;
  if (next == ptrHead) return;                                // queue full
  ptrQueue[ptrTail] = ip; ptrTail = next;
}

static void ptrTick() {
  uint32_t now = millis();
  if (ptrNow.used && now - ptrNow.t > 3000) ptrNow.used = false;
  if (ptrNow.used || ptrHead == ptrTail || gateway == IPAddress()) return;
  IPAddress ip = ptrQueue[ptrHead]; ptrHead = (ptrHead + 1) % 8;
  uint8_t b[4] = { ip[0], ip[1], ip[2], ip[3] };
  char rev[48]; core::reverseName(b, rev, sizeof(rev));
  uint16_t id = (uint16_t)esp_random();
  size_t n = core::buildQuery(id, rev, 12, outBuf, sizeof(outBuf));
  if (!n) return;
  ptrNow = { true, id, ip, now };
  upSock.writeTo(outBuf, n, gateway, 53);
}

static void ptrAnswer(const Pkt& k) {
  char host[64];
  if (core::firstPtrName(k.data, k.len, host, sizeof(host)) && host[0]) nameSetAuto(ptrNow.ip, host);
  ptrNow.used = false;
}

// ---------------------------------------------------------- forward ----
static uint16_t newQueryId() {
  for (int tries = 0; tries < 8; tries++) {
    uint16_t id = (uint16_t)esp_random();
    bool clash = false;
    for (int i = 0; i < PENDING_N && !clash; i++) clash = pend[i].used && pend[i].newId == id;
    if (!clash) return id;
  }
  return (uint16_t)esp_random();
}

static void forward(Pkt& k, uint64_t key, uint16_t qtype) {
  uint32_t now = millis();
  int slot = -1, oldest = -1;
  for (int i = 0; i < PENDING_N; i++) {
    if (!pend[i].used) { slot = i; break; }
    if (oldest < 0 || now - pend[i].t > now - pend[oldest].t) oldest = i;
  }
  if (slot < 0) { slot = oldest; st.evicted++; }               // full: give up the oldest
  Pending& p = pend[slot];
  p.used = true; p.up = upIdx; p.qtype = qtype; p.key = key;
  p.origId = (uint16_t)((k.data[0] << 8) | k.data[1]);
  p.newId = newQueryId();
  p.client = k.ip; p.cport = k.port; p.t = now;
  k.data[0] = p.newId >> 8; k.data[1] = p.newId & 0xFF;
  upSock.writeTo(k.data, k.len, upstreams[upIdx], 53);
  st.forwarded++;
}

// ------------------------------------------------------------ client ----
static void handleClient(Pkt& k) {
  if (LAN_ONLY && !isLan(k.ip)) { st.refused++; return; }
  if (k.len < 12) { st.malformed++; return; }
  if (k.data[2] & 0x80) return;                              // a response: not for us
  uint8_t  opcode = (k.data[2] >> 3) & 0x0F;
  uint16_t qd = (uint16_t)((k.data[4] << 8) | k.data[5]);
  static char name[256];
  uint16_t qtype = 0, qclass = 0;
  size_t qend = (opcode == 0 && qd == 1) ? core::parseQuestion(k.data, k.len, name, sizeof(name), qtype, qclass) : 0;

  if (!qend) {                                               // unusual query: pass it on
    if (opcode == 0 && qd == 1) st.malformed++;
    statQuery(nullptr, k.ip, qtype, ACT_FORWARD, false);
    forward(k, 0, 0);
    return;
  }
  int dec = paused ? DEC_ALLOW : blockDecision(name);
  bool byUser = dec == DEC_ALLOW_USER;
  if (dec == DEC_BLOCK_LIST || dec == DEC_BLOCK_USER) {
    size_t n = core::buildBlocked(k.data, qend, qtype, BLOCK_TTL, outBuf, sizeof(outBuf));
    if (n) dnsSrv.writeTo(outBuf, n, k.ip, k.port);
    statQuery(name, k.ip, qtype, dec == DEC_BLOCK_USER ? ACT_BLOCK_USER : ACT_BLOCK_LIST, false);
    blockLedUntil = millis() + 80;
  } else {
    uint64_t key = core::questionKey(name, strlen(name), qtype);
    size_t n = (qclass == 1 && cacheReady) ? cache.get(key, qtype, millis(), outBuf, sizeof(outBuf)) : 0;
    if (n) {
      outBuf[0] = k.data[0]; outBuf[1] = k.data[1];          // the client's ID
      dnsSrv.writeTo(outBuf, n, k.ip, k.port);
      statQuery(name, k.ip, qtype, ACT_CACHE, byUser);
    } else {
      statQuery(name, k.ip, qtype, ACT_FORWARD, byUser);
      forward(k, qclass == 1 ? key : 0, qtype);
    }
  }
  ptrRequest(k.ip);
}

// ---------------------------------------------------------- upstream ----
static void handleUpstream(Pkt& k) {
  if (k.port != 53 || k.len < 12 || !(k.data[2] & 0x80)) return;
  uint16_t id = (uint16_t)((k.data[0] << 8) | k.data[1]);
  if (ptrNow.used && id == ptrNow.id && k.ip == gateway) { ptrAnswer(k); return; }

  for (int i = 0; i < PENDING_N; i++) {
    Pending& p = pend[i];
    if (!p.used || p.newId != id || !(k.ip == upstreams[p.up])) continue;
    if (p.key) {                                             // must answer the same question
      static char name[256];
      uint16_t qt = 0, qc = 0;
      if (!core::parseQuestion(k.data, k.len, name, sizeof(name), qt, qc)) return;
      if (core::questionKey(name, strlen(name), qt) != p.key) return;
    }
    k.data[0] = p.origId >> 8; k.data[1] = p.origId & 0xFF;
    dnsSrv.writeTo(k.data, k.len, p.client, p.cport);
    if ((k.data[3] & 0x0F) == 2) st.servfail++;
    if (p.key && cacheReady) {
      uint32_t ttl = core::cacheTtl(k.data, k.len, CACHE_MAX_TTL, CACHE_NEG_TTL);
      if (ttl) cache.put(p.key, p.qtype, k.data, k.len, ttl, millis());
    }
    statAnswer(millis() - p.t);
    if (p.up == upIdx) consecutiveTimeouts = 0;
    p.used = false;
    return;
  }
}

// ------------------------------------------------------- maintenance ----
static void sweep() {
  uint32_t now = millis();
  for (int i = 0; i < PENDING_N; i++) {
    Pending& p = pend[i];
    if (!p.used || now - p.t <= PENDING_TIMEOUT_MS) continue;
    p.used = false;
    st.timeouts++;
    if (p.up == upIdx && ++consecutiveTimeouts >= 3) {
      upIdx ^= 1; consecutiveTimeouts = 0; switchedAt = now;
      Serial.printf("[dns] upstream not answering, switching to %s\n", upstreams[upIdx].toString().c_str());
    }
  }
  if (upIdx == 1 && now - switchedAt > PRIMARY_RETRY_MS) {    // give the primary another chance
    upIdx = 0; consecutiveTimeouts = 0; switchedAt = now;
  }
}

static void refreshNet() {
  IPAddress gw = WiFi.gatewayIP();
  IPAddress g6;
#if ENABLE_IPV6
  g6 = WiFi.globalIPv6();
#endif
  Lock l;
  gateway = gw;
  v6prefixCount = 0;
  if (g6.type() == IPv6 && g6 != IPAddress(IPv6)) {
    for (int i = 0; i < 8; i++) v6prefix[i] = g6[i];
    v6prefixCount = 1;
  }
}

static void dnsTask(void*) {
  uint32_t lastSweep = 0, lastNet = 0;
  refreshNet(); lastNet = millis();
  for (;;) {
    uint8_t i;
    if (xQueueReceive(readyQ, &i, pdMS_TO_TICKS(50)) == pdTRUE) {
      {
        Lock l;
        Pkt& k = pool[i];
        if (k.src == SRC_CLIENT) handleClient(k); else handleUpstream(k);
      }
      xQueueSend(freeQ, &i, 0);
    }
    uint32_t now = millis();
    if (now - lastSweep >= 100) { lastSweep = now; Lock l; sweep(); ptrTick(); }
    if (now - lastNet >= 60000) { lastNet = now; refreshNet(); }
  }
}

// ------------------------------------------------------------- start ----
void dnsStart() {
  if (running) return;
  pool = (Pkt*)ps_malloc(sizeof(Pkt) * POOL_N);
  if (!pool) pool = (Pkt*)malloc(sizeof(Pkt) * POOL_N);
  pend = (Pending*)calloc(PENDING_N, sizeof(Pending));
  freeQ = xQueueCreate(POOL_N, 1);
  readyQ = xQueueCreate(POOL_N, 1);
  if (!pool || !pend || !freeQ || !readyQ) { Serial.println("[dns] out of memory"); return; }
  for (int i = 0; i < POOL_N; i++) { new (&pool[i]) Pkt(); uint8_t b = i; xQueueSend(freeQ, &b, 0); }

  auto* slots = (core::DnsCache::Slot*)ps_malloc(sizeof(core::DnsCache::Slot) * CACHE_SLOTS);
  auto* ring = (uint8_t*)ps_malloc(CACHE_RING_KB * 1024);
  if (slots && ring) { cache.init(slots, CACHE_SLOTS, ring, CACHE_RING_KB * 1024); cacheReady = true; }
  else Serial.println("[dns] no memory for the cache, running without it");

  dnsSrv.onPacket([](AsyncUDPPacket& p) { enqueue(p, SRC_CLIENT); });
  upSock.onPacket([](AsyncUDPPacket& p) { enqueue(p, SRC_UPSTREAM); });
  bool okSrv = dnsSrv.listen(53);                           // IPv4 + IPv6
  bool okUp = upSock.listen(0);                              // random local port
  xTaskCreatePinnedToCore(dnsTask, "dns", 8192, nullptr, 4, nullptr, 0);
  running = okSrv && okUp;
  Serial.printf("[dns] %s on port 53 (IPv4%s), cache %s\n", running ? "ready" : "FAILED",
                ENABLE_IPV6 ? " + IPv6" : "", cacheReady ? "on" : "off");
}

bool dnsRunning() { return running; }

void dnsCacheFlush() {
  Lock l;
  if (!cacheReady) return;
  uint32_t h = cache.hits, m = cache.misses, s = cache.stores;
  cache.flush();
  cache.hits = h; cache.misses = m; cache.stores = s;
}

void dnsJson(String& j) {
  uint32_t inFlight = 0;
  for (int i = 0; pend && i < PENDING_N; i++) if (pend[i].used) inFlight++;
  uint32_t hits = cacheReady ? cache.hits : 0, misses = cacheReady ? cache.misses : 0;
  j += ",\"cacheHits\":";    j += hits;
  j += ",\"cacheMisses\":";  j += misses;
  j += ",\"cacheEntries\":"; j += cacheReady ? cache.entries(millis()) : 0;
  j += ",\"cacheSlots\":";   j += (uint32_t)CACHE_SLOTS;
  j += ",\"inFlight\":";     j += inFlight;
  j += ",\"poolDrops\":";    j += __atomic_load_n(&poolDrops, __ATOMIC_RELAXED);
  j += ",\"netDrops\":";     j += (uint32_t)dnsSrv.dropCount();
  j += ",\"upstream\":\"";   j += upstreams[upIdx].toString(); j += "\"";
  j += ",\"gateway\":\"";    j += gateway.toString(); j += "\"";
  j += ",\"dnsOk\":";        j += running ? "true" : "false";
}
