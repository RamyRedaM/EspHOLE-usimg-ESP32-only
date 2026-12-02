// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// core.cpp : pure logic, see core.h. No Arduino / ESP-IDF includes here.
#include "core.h"
#include <string.h>
#include <stdio.h>
#include <algorithm>

namespace core {

// =============================================================== Hashing ===
uint32_t fnv1a32(const char* s, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 16777619u; }
  return h;
}

uint64_t fnv1a64(const char* s, size_t n) {
  uint64_t h = 14695981039346656037ull;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 1099511628211ull; }
  return h;
}

uint64_t fmix64(uint64_t k) {
  k ^= k >> 33; k *= 0xff51afd7ed558ccdull;
  k ^= k >> 33; k *= 0xc4ceb9fe1a85ec53ull;
  k ^= k >> 33;
  return k;
}

// ========================================================== List lookup ===
bool listHasKey(const ListView& v, uint64_t key) {
  if (!v.index || !v.entries || v.count == 0) return false;
  uint32_t b = keyBucket(key);
  if (b >= BUCKETS) return false;
  uint32_t lo = v.index[b], hi = v.index[b + 1];
  if (hi > v.count || lo > hi) return false;
  uint32_t want = keyLow(key);
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    uint32_t x = v.entries[mid];
    if (x == want) return true;
    if (x < want) lo = mid + 1; else hi = mid;
  }
  return false;
}

bool listHasHash32(const ListView& v, uint32_t h) {
  if (!v.entries || v.count == 0) return false;
  uint32_t lo = 0, hi = v.count;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    uint32_t x = v.entries[mid];
    if (x == h) return true;
    if (x < h) lo = mid + 1; else hi = mid;
  }
  return false;
}

bool ehb2Validate(const uint32_t* index, const uint32_t* entries, uint32_t count) {
  if (index[0] != 0 || index[BUCKETS] != count) return false;
  for (uint32_t b = 0; b < BUCKETS; b++) {
    uint32_t lo = index[b], hi = index[b + 1];
    if (lo > hi || hi > count) return false;
    for (uint32_t i = lo + 1; i < hi; i++)
      if (entries[i - 1] >= entries[i]) return false;     // strictly sorted
  }
  return true;
}

// ============================================================= Builder ===
static const uint32_t OVERFLOW_BIT = 0x80000000u;

void Builder::init(uint32_t* index, uint32_t* fill, uint32_t* raw, uint32_t* entries, uint32_t cap) {
  index_ = index; fill_ = fill; raw_ = raw; entries_ = entries; cap_ = cap;
  memset(index_, 0, (BUCKETS + 1) * sizeof(uint32_t));
  memset(fill_, 0, BUCKETS * sizeof(uint32_t));
  memset(raw_, 0, BUCKETS * sizeof(uint32_t));
  counted_ = 0; lost_ = 0; stored_ = 0; retried_ = false;
}

void Builder::count(uint64_t key) {
  uint32_t b = keyBucket(key);
  if (b >= BUCKETS) return;
  if (raw_[b] < OVERFLOW_BIT - 1) raw_[b]++;
  counted_++;
}

void Builder::beginPlace() {
  // Space for each bucket: its pass-1 count, scaled down if the total is
  // bigger than the capacity. Duplicates are removed when a bucket fills up.
  uint64_t total = counted_;
  uint32_t running = 0;
  for (uint32_t b = 0; b < BUCKETS; b++) {
    uint64_t c = raw_[b] & ~OVERFLOW_BIT;
    uint32_t capb = total <= cap_ ? (uint32_t)c : (uint32_t)(c * cap_ / (total ? total : 1));
    index_[b] = running;
    running += capb;
    fill_[b] = 0;
  }
  index_[BUCKETS] = running;      // <= cap_
  lost_ = 0;
}

void Builder::compactBucket(uint32_t b) {
  uint32_t start = index_[b], n = fill_[b];
  if (n < 2) return;
  uint32_t* e = entries_ + start;
  std::sort(e, e + n);
  uint32_t u = 1;
  for (uint32_t i = 1; i < n; i++) if (e[i] != e[u - 1]) e[u++] = e[i];
  fill_[b] = u;
}

void Builder::place(uint64_t key) {
  uint32_t b = keyBucket(key);
  if (b >= BUCKETS) return;
  uint32_t start = index_[b], capb = index_[b + 1] - start;
  if (fill_[b] >= capb) {
    compactBucket(b);                 // maybe duplicates were using the room
    if (fill_[b] >= capb) {
      const uint32_t* e = entries_ + start;
      if (std::binary_search(e, e + fill_[b], keyLow(key))) return;   // just a duplicate
      lost_++; raw_[b] |= OVERFLOW_BIT; return;
    }
  }
  entries_[start + fill_[b]++] = keyLow(key);
}

uint32_t Builder::finish() {
  uint32_t w = 0;
  for (uint32_t b = 0; b < BUCKETS; b++) {
    uint32_t start = index_[b];      // read before index_[b] is rewritten
    compactBucket(b);
    uint32_t n = fill_[b];
    if (n && w != start) memmove(entries_ + w, entries_ + start, (size_t)n * 4);
    index_[b] = w;                   // w <= start, so later buckets are untouched
    w += n;
  }
  index_[BUCKETS] = w;
  stored_ = w;
  return w;
}

bool Builder::needsRetry() const {
  return !retried_ && lost_ > 0 && stored_ < cap_;
}

void Builder::beginRetry() {
  // After finish(): buckets that never overflowed know their exact unique
  // count. Give them exactly that, and share the rest of the space between
  // the buckets that overflowed, in proportion to their pass-1 counts.
  retried_ = true;
  uint64_t fixed = 0, overRaw = 0;
  for (uint32_t b = 0; b < BUCKETS; b++) {
    uint32_t uniq = index_[b + 1] - index_[b];
    if (raw_[b] & OVERFLOW_BIT) overRaw += raw_[b] & ~OVERFLOW_BIT;
    else fixed += uniq;
    fill_[b] = uniq;                 // remember the unique count for now
  }
  uint64_t spare = cap_ > fixed ? cap_ - fixed : 0;
  uint32_t running = 0;
  for (uint32_t b = 0; b < BUCKETS; b++) {
    uint32_t uniq = fill_[b], capb;
    if (raw_[b] & OVERFLOW_BIT) {
      capb = (uint32_t)((uint64_t)(raw_[b] & ~OVERFLOW_BIT) * spare / (overRaw ? overRaw : 1));
      if (capb < uniq) capb = uniq;
    } else {
      capb = uniq;
    }
    if ((uint64_t)running + capb > cap_) capb = cap_ - running;
    index_[b] = running;
    running += capb;
    fill_[b] = 0;
    raw_[b] &= ~OVERFLOW_BIT;
  }
  index_[BUCKETS] = running;
  lost_ = 0;
}

// ========================================================= Domain text ===
bool domainMatch(const char* name, const char* d) {
  size_t n = strlen(name), m = strlen(d);
  if (m == 0 || m > n) return false;
  if (memcmp(name + (n - m), d, m) != 0) return false;
  return n == m || name[n - m - 1] == '.';
}

static const char* const SKIP_NAMES[] = {
  "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
  "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes",
  "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
};

bool validDomain(const char* d, size_t n) {
  if (n < 3 || n > 253) return false;
  bool dot = false, alpha = false;
  size_t label = 0;
  for (size_t i = 0; i < n; i++) {
    char c = d[i];
    if (c == '.') {
      if (i == 0 || d[i - 1] == '.') return false;
      dot = true; label = 0; continue;
    }
    if (++label > 63) return false;
    if ((c >= 'a' && c <= 'z') || c == '-' || c == '_') { alpha = true; continue; }
    if (c >= '0' && c <= '9') continue;
    return false;
  }
  if (d[n - 1] == '.') return false;
  if (!dot || !alpha) return false;
  for (size_t i = 0; i < sizeof(SKIP_NAMES) / sizeof(SKIP_NAMES[0]); i++)
    if (strlen(SKIP_NAMES[i]) == n && memcmp(SKIP_NAMES[i], d, n) == 0) return false;
  return true;
}

size_t normalizeDomain(char* d) {
  size_t n = 0;
  for (; d[n]; n++) if (d[n] >= 'A' && d[n] <= 'Z') d[n] += 32;
  while (n && d[n - 1] == '.') d[--n] = 0;
  return validDomain(d, n) ? n : 0;
}

static bool looksLikeIp(const char* t) {
  for (; *t; t++)
    if (!((*t >= '0' && *t <= '9') || *t == '.' || *t == ':' || (*t >= 'a' && *t <= 'f'))) return false;
  return true;
}

void parseListLine(char* line, DomainCallback cb, void* ctx) {
  char* hash = strchr(line, '#'); if (hash) *hash = 0;
  for (char* p = line; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
  while (*line == ' ' || *line == '\t') line++;
  if (!*line || *line == '!' || *line == '[') return;

  if (line[0] == '|' && line[1] == '|') {           // adblock syntax
    char* end = strchr(line, '^');
    if (!end || strchr(line, '$')) return;
    *end = 0;
    size_t n = normalizeDomain(line + 2);
    if (n) cb(ctx, line + 2, n);
    return;
  }
  char* tok[8]; int nt = 0;
  char* save = nullptr;
  for (char* t = strtok_r(line, " \t\r", &save); t && nt < 8; t = strtok_r(nullptr, " \t\r", &save)) tok[nt++] = t;
  if (nt == 1) {
    size_t n = normalizeDomain(tok[0]);
    if (n) cb(ctx, tok[0], n);
    return;
  }
  if (nt >= 2 && looksLikeIp(tok[0]))
    for (int i = 1; i < nt; i++) { size_t n = normalizeDomain(tok[i]); if (n) cb(ctx, tok[i], n); }
}

// ========================================================= DNS packets ===
static inline uint16_t rd16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr32(uint8_t* p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

size_t parseQuestion(const uint8_t* p, size_t len, char* name, size_t nameMax,
                     uint16_t& qtype, uint16_t& qclass) {
  if (len < 12 || nameMax < 2) return 0;
  size_t i = 12, o = 0;
  while (true) {
    if (i >= len) return 0;
    uint8_t l = p[i++];
    if (l == 0) break;
    if (l & 0xC0) return 0;                 // no compression in questions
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
  qtype = rd16(p + i); qclass = rd16(p + i + 2);
  return i + 4;
}

size_t buildBlocked(const uint8_t* q, size_t qend, uint16_t qtype, uint32_t ttl,
                    uint8_t* out, size_t outMax) {
  if (qend < 12 || qend + 28 > outMax) return 0;
  memcpy(out, q, qend);
  out[2] = 0x80 | (q[2] & 0x79);           // QR, keep opcode + RD
  out[3] = 0x80;                            // RA, NOERROR
  const bool isA = (qtype == 1), isAAAA = (qtype == 28);
  out[4] = 0; out[5] = 1;
  out[6] = 0; out[7] = (isA || isAAAA) ? 1 : 0;
  out[8] = out[9] = out[10] = out[11] = 0;
  size_t o = qend;
  if (isA || isAAAA) {
    out[o++] = 0xC0; out[o++] = 0x0C;       // name: pointer to the question
    out[o++] = 0;    out[o++] = (uint8_t)qtype;
    out[o++] = 0;    out[o++] = 1;          // class IN
    wr32(out + o, ttl); o += 4;
    uint8_t rdlen = isA ? 4 : 16;
    out[o++] = 0; out[o++] = rdlen;
    memset(out + o, 0, rdlen); o += rdlen;
  }
  return o;
}

size_t buildQuery(uint16_t id, const char* name, uint16_t qtype, uint8_t* out, size_t outMax) {
  size_t n = strlen(name);
  if (n == 0 || n > 253 || 12 + n + 2 + 4 > outMax) return 0;
  out[0] = id >> 8; out[1] = id & 0xFF;
  out[2] = 0x01; out[3] = 0x00;             // RD
  out[4] = 0; out[5] = 1; out[6] = out[7] = out[8] = out[9] = out[10] = out[11] = 0;
  size_t o = 12;
  const char* s = name;
  while (*s) {
    const char* dot = strchr(s, '.');
    size_t l = dot ? (size_t)(dot - s) : strlen(s);
    if (l == 0 || l > 63) return 0;
    out[o++] = (uint8_t)l;
    memcpy(out + o, s, l); o += l;
    s += l; if (*s == '.') s++;
  }
  out[o++] = 0;
  out[o++] = qtype >> 8; out[o++] = qtype & 0xFF;
  out[o++] = 0; out[o++] = 1;
  return o;
}

size_t skipName(const uint8_t* p, size_t len, size_t off) {
  for (int guard = 0; guard < 128; guard++) {
    if (off >= len) return 0;
    uint8_t l = p[off];
    if (l == 0) return off + 1;
    if ((l & 0xC0) == 0xC0) return off + 2 <= len ? off + 2 : 0;
    if (l & 0xC0) return 0;
    off += 1 + l;
  }
  return 0;
}

bool readName(const uint8_t* p, size_t len, size_t off, char* out, size_t outMax) {
  size_t o = 0;
  int jumps = 0;
  if (outMax == 0) return false;
  while (true) {
    if (off >= len) return false;
    uint8_t l = p[off];
    if (l == 0) break;
    if ((l & 0xC0) == 0xC0) {
      if (off + 1 >= len || ++jumps > 16) return false;
      off = ((size_t)(l & 0x3F) << 8) | p[off + 1];
      continue;
    }
    if (l & 0xC0) return false;
    if (off + 1 + l > len) return false;
    if (o) { if (o + 1 >= outMax) return false; out[o++] = '.'; }
    if (o + l >= outMax) return false;
    for (uint8_t k = 0; k < l; k++) {
      char c = (char)p[off + 1 + k];
      if (c >= 'A' && c <= 'Z') c += 32;
      out[o++] = c;
    }
    off += 1 + l;
  }
  out[o] = 0;
  return true;
}

// Walks count resource records starting at off. Calls fn for each record.
template <typename F>
static bool walkRRs(const uint8_t* p, size_t len, size_t& off, uint32_t count, F fn) {
  for (uint32_t i = 0; i < count; i++) {
    off = skipName(p, len, off);
    if (!off || off + 10 > len) return false;
    uint16_t type = rd16(p + off);
    uint16_t rdlen = rd16(p + off + 8);
    if (off + 10 + rdlen > len) return false;
    fn(type, off, rdlen);
    off += 10 + rdlen;
  }
  return true;
}

static size_t skipQuestions(const uint8_t* p, size_t len, uint16_t qd) {
  size_t off = 12;
  for (uint16_t i = 0; i < qd; i++) {
    off = skipName(p, len, off);
    if (!off || off + 4 > len) return 0;
    off += 4;
  }
  return off;
}

uint32_t cacheTtl(const uint8_t* p, size_t len, uint32_t maxTtl, uint32_t negTtl) {
  if (len < 12) return 0;
  if (!(p[2] & 0x80) || (p[2] & 0x02)) return 0;       // not a response, or truncated
  uint8_t rcode = p[3] & 0x0F;
  if (rcode != 0 && rcode != 3) return 0;               // only NOERROR / NXDOMAIN
  uint16_t qd = rd16(p + 4), an = rd16(p + 6), ns = rd16(p + 8);
  if (qd != 1) return 0;
  size_t off = skipQuestions(p, len, qd);
  if (!off) return 0;
  uint32_t ansMin = 0xFFFFFFFFu, authMin = 0xFFFFFFFFu;
  bool ok = walkRRs(p, len, off, an, [&](uint16_t type, size_t o, uint16_t) {
    if (type != 41) { uint32_t t = rd32(p + o + 4); if (t < ansMin) ansMin = t; }
  });
  if (!ok) return 0;
  ok = walkRRs(p, len, off, ns, [&](uint16_t type, size_t o, uint16_t) {
    if (type != 41) { uint32_t t = rd32(p + o + 4); if (t < authMin) authMin = t; }
  });
  if (!ok) return 0;
  uint32_t ttl;
  if (rcode == 3 || an == 0) {                           // negative answer
    ttl = authMin != 0xFFFFFFFFu ? authMin : negTtl;
    if (ttl > negTtl) ttl = negTtl;
  } else {
    ttl = ansMin == 0xFFFFFFFFu ? 0 : ansMin;
    if (ttl > maxTtl) ttl = maxTtl;
  }
  return ttl;
}

bool ageTtls(uint8_t* p, size_t len, uint32_t age) {
  if (len < 12) return false;
  uint16_t qd = rd16(p + 4), an = rd16(p + 6), ns = rd16(p + 8), ar = rd16(p + 10);
  size_t off = skipQuestions(p, len, qd);
  if (!off) return false;
  return walkRRs(p, len, off, (uint32_t)an + ns + ar, [&](uint16_t type, size_t o, uint16_t) {
    if (type == 41) return;                              // OPT: TTL field is flags
    uint32_t t = rd32(p + o + 4);
    wr32(p + o + 4, t > age ? t - age : 0);
  });
}

bool firstPtrName(const uint8_t* p, size_t len, char* out, size_t outMax) {
  if (len < 12 || (p[3] & 0x0F) != 0) return false;
  uint16_t qd = rd16(p + 4), an = rd16(p + 6);
  size_t off = skipQuestions(p, len, qd);
  if (!off) return false;
  bool found = false;
  walkRRs(p, len, off, an, [&](uint16_t type, size_t o, uint16_t) {
    if (!found && type == 12) found = readName(p, len, o + 10, out, outMax);
  });
  return found;
}

void reverseName(const uint8_t ip[4], char* out, size_t outMax) {
  snprintf(out, outMax, "%u.%u.%u.%u.in-addr.arpa", ip[3], ip[2], ip[1], ip[0]);
}

// =========================================================== DNS cache ===
void DnsCache::init(Slot* slots, uint32_t slotCount, uint8_t* ring, uint32_t ringBytes) {
  slots_ = slots; mask_ = slotCount - 1; ring_ = ring; ringBytes_ = ringBytes;
  flush();
}

void DnsCache::flush() {
  if (slots_) memset(slots_, 0, (size_t)(mask_ + 1) * sizeof(Slot));
  writePos_ = 0; hits = misses = stores = 0;
}

bool DnsCache::alive(const Slot& s, uint32_t nowMs) const {
  if (!s.len) return false;
  if ((uint32_t)(nowMs - s.storedMs) >= s.ttlMs) return false;
  return (uint32_t)(writePos_ - s.pos) <= ringBytes_;     // not overwritten yet
}

void DnsCache::put(uint64_t key, uint16_t qtype, const uint8_t* resp, size_t len, uint32_t ttlSec, uint32_t nowMs) {
  if (!slots_ || !len || len > CACHE_MAX_ANSWER || len > ringBytes_ / 4 || !ttlSec) return;
  if (ttlSec > 86400) ttlSec = 86400;
  uint32_t i0 = (uint32_t)key & mask_, i1 = i0 ^ 1;
  Slot* s;
  if (slots_[i0].key == key && slots_[i0].qtype == qtype) s = &slots_[i0];
  else if (slots_[i1].key == key && slots_[i1].qtype == qtype) s = &slots_[i1];
  else if (!alive(slots_[i0], nowMs)) s = &slots_[i0];
  else if (!alive(slots_[i1], nowMs)) s = &slots_[i1];
  else {                                                   // evict the one expiring first
    uint32_t r0 = slots_[i0].ttlMs - (nowMs - slots_[i0].storedMs);
    uint32_t r1 = slots_[i1].ttlMs - (nowMs - slots_[i1].storedMs);
    s = r0 <= r1 ? &slots_[i0] : &slots_[i1];
  }
  uint32_t off = writePos_ % ringBytes_;
  if (off + len > ringBytes_) { writePos_ += ringBytes_ - off; off = 0; }
  memcpy(ring_ + off, resp, len);
  s->key = key; s->qtype = qtype; s->storedMs = nowMs; s->ttlMs = ttlSec * 1000u;
  s->pos = writePos_; s->len = (uint16_t)len;
  writePos_ += (uint32_t)len;
  stores++;
}

size_t DnsCache::get(uint64_t key, uint16_t qtype, uint32_t nowMs, uint8_t* out, size_t outMax) {
  if (!slots_) return 0;
  uint32_t i0 = (uint32_t)key & mask_;
  for (uint32_t i : { i0, i0 ^ 1 }) {
    Slot& s = slots_[i];
    if (s.key != key || s.qtype != qtype || !alive(s, nowMs)) continue;
    if (s.len > outMax) break;
    memcpy(out, ring_ + (s.pos % ringBytes_), s.len);
    ageTtls(out, s.len, (nowMs - s.storedMs) / 1000u);
    hits++;
    return s.len;
  }
  misses++;
  return 0;
}

uint32_t DnsCache::entries(uint32_t nowMs) const {
  uint32_t n = 0;
  for (uint32_t i = 0; slots_ && i <= mask_; i++) if (alive(slots_[i], nowMs)) n++;
  return n;
}

// ======================================================= Network checks ===
bool isLanV4(const uint8_t ip[4]) {
  if (ip[0] == 10 || ip[0] == 127) return true;
  if (ip[0] == 172 && (ip[1] & 0xF0) == 16) return true;
  if (ip[0] == 192 && ip[1] == 168) return true;
  if (ip[0] == 169 && ip[1] == 254) return true;
  if (ip[0] == 100 && (ip[1] & 0xC0) == 64) return true;
  return false;
}

bool isLanV6(const uint8_t ip[16], const uint8_t* prefixes, int prefixCount) {
  if (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) return true;           // link-local
  if ((ip[0] & 0xFE) == 0xFC) return true;                            // unique local
  static const uint8_t loop[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
  if (memcmp(ip, loop, 16) == 0) return true;
  for (int i = 0; i < prefixCount; i++)
    if (memcmp(ip, prefixes + i * 8, 8) == 0) return true;            // our own /64
  return false;
}

static bool startsWithNoCase(const char* s, const char* prefix) {
  for (; *prefix; s++, prefix++) {
    char a = *s, b = *prefix;
    if (a >= 'A' && a <= 'Z') a += 32;
    if (b >= 'A' && b <= 'Z') b += 32;
    if (a != b) return false;
  }
  return true;
}

bool sameOrigin(const char* origin, const char* referer, const char* host) {
  if (!host || !*host) return false;
  char expect[96];
  snprintf(expect, sizeof(expect), "http://%s", host);
  size_t el = strlen(expect);
  if (origin && *origin) {
    if (strcmp(origin, "null") == 0) return false;
    return strlen(origin) == el && startsWithNoCase(origin, expect);
  }
  if (referer && *referer) {
    if (!startsWithNoCase(referer, expect)) return false;
    char next = referer[el];
    return next == 0 || next == '/' || next == '?';
  }
  return true;    // no browser headers at all: not a cross-site browser request
}

}  // namespace core
