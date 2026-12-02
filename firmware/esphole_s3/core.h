// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  core.h : pure logic with no Arduino or ESP-IDF dependency.
//  Everything here is unit-tested on a PC (see tests/host_tests.cpp).
//
//  * Domain hashing and the EHB2 blocklist format (46-bit fingerprints,
//    16384 buckets, 4 bytes per domain + 64 KB index)
//  * Two-pass list builder that needs no extra memory per domain
//  * Hosts / domain / adblock list line parser
//  * DNS packet helpers (question parsing, blocked answers, TTL handling)
//  * TTL-aware DNS answer cache working on caller-provided memory
//  * LAN client check and same-origin (CSRF) check
// ============================================================================
#pragma once
#include <stdint.h>
#include <stddef.h>

namespace core {

// ------------------------------------------------------------- Hashing ----
uint32_t fnv1a32(const char* s, size_t n);               // legacy EHB1 lists
uint64_t fnv1a64(const char* s, size_t n);
uint64_t fmix64(uint64_t k);                             // MurmurHash3 finalizer

static const int      BUCKET_BITS = 14;
static const uint32_t BUCKETS     = 1u << BUCKET_BITS;   // 16384
static const uint32_t KEY_BITS    = 46;                   // 14 bucket + 32 stored

// 46-bit fingerprint of a lower-case domain name
inline uint64_t domainKey(const char* s, size_t n) { return fmix64(fnv1a64(s, n)) >> (64 - KEY_BITS); }
inline uint32_t keyBucket(uint64_t k) { return (uint32_t)(k >> 32); }
inline uint32_t keyLow(uint64_t k)    { return (uint32_t)k; }

// --------------------------------------------------------- List format ----
// EHB2 file: "EHB2" | u32 count | u8 bucketBits(14) | 3 x 0 |
//            u32 index[BUCKETS+1] (start of each bucket, index[BUCKETS]=count) |
//            u32 entries[count] (low 32 bits of the key, sorted inside a bucket)
static const size_t EHB2_HEADER = 12;
static const size_t EHB2_INDEX_BYTES = (BUCKETS + 1) * 4;
inline size_t ehb2FileSize(uint32_t count) { return EHB2_HEADER + EHB2_INDEX_BYTES + (size_t)count * 4; }

struct ListView {
  const uint32_t* index;     // BUCKETS+1 offsets (EHB2) or nullptr (EHB1)
  const uint32_t* entries;
  uint32_t        count;
};

bool listHasKey(const ListView& v, uint64_t key);          // EHB2 lookup
bool listHasHash32(const ListView& v, uint32_t h);         // EHB1 lookup

// Checks an EHB2 index + entries for consistency (monotonic, sorted buckets)
bool ehb2Validate(const uint32_t* index, const uint32_t* entries, uint32_t count);

// ---------------------------------------------------- Two-pass builder ----
// Pass 1: count(key) for every domain.   beginPlace(): split the space.
// Pass 2: place(key) for every domain.   finish(): sort, de-duplicate,
// compact and write the final index. Memory: index (BUCKETS+1 u32), fill
// and raw (BUCKETS u32 each) and entries (cap u32), from the caller.
class Builder {
public:
  // index: BUCKETS+1 u32, fill + raw: BUCKETS u32 each, entries: cap u32
  void init(uint32_t* index, uint32_t* fill, uint32_t* raw, uint32_t* entries, uint32_t cap);
  void count(uint64_t key);
  void beginPlace();
  void place(uint64_t key);
  uint32_t finish();                 // returns the number of unique domains
  // If some buckets overflowed while others had room left (many duplicates
  // in the raw lists), re-split the space using what finish() learned and
  // run the placing pass once more: beginRetry(), place()..., finish().
  bool needsRetry() const;
  void beginRetry();
  uint64_t counted() const { return counted_; }
  uint32_t lost() const { return lost_; }    // domains that did not fit
private:
  void compactBucket(uint32_t b);
  uint32_t* index_ = nullptr;
  uint32_t* fill_ = nullptr;
  uint32_t* raw_ = nullptr;          // pass-1 count; bit 31 = bucket overflowed
  uint32_t* entries_ = nullptr;
  uint32_t  cap_ = 0;
  uint64_t  counted_ = 0;
  uint32_t  lost_ = 0;
  uint32_t  stored_ = 0;
  bool      retried_ = false;
};

// --------------------------------------------------------- Domain text ----
// true if name == d or name ends with "." + d
bool domainMatch(const char* name, const char* d);
// letters, digits, '-', '_', dots; at least one dot and one letter; not an IP
bool validDomain(const char* d, size_t n);
// Lower-cases, strips a trailing dot, validates. Returns length or 0.
size_t normalizeDomain(char* d);
// Parses one list line (hosts, plain, "||domain^"). Modifies the line.
typedef void (*DomainCallback)(void* ctx, const char* domain, size_t len);
void parseListLine(char* line, DomainCallback cb, void* ctx);

// ------------------------------------------------------- DNS packets -----
// Parses the single question. Lower-cases the name. Returns the offset just
// after the question, or 0 if malformed.
size_t parseQuestion(const uint8_t* p, size_t len, char* name, size_t nameMax,
                     uint16_t& qtype, uint16_t& qclass);
// Builds the 0.0.0.0 / :: (or empty NOERROR) answer for a blocked query.
size_t buildBlocked(const uint8_t* query, size_t qend, uint16_t qtype, uint32_t ttl,
                    uint8_t* out, size_t outMax);
// Builds a minimal query (used for PTR lookups of device names)
size_t buildQuery(uint16_t id, const char* name, uint16_t qtype, uint8_t* out, size_t outMax);
// Offset after a (possibly compressed) name, or 0
size_t skipName(const uint8_t* p, size_t len, size_t off);
// Reads a (possibly compressed) name as dotted text. Returns false if bad.
bool readName(const uint8_t* p, size_t len, size_t off, char* out, size_t outMax);
// Decides if and how long a response may be cached.
//   returns seconds (0 = do not cache)
uint32_t cacheTtl(const uint8_t* p, size_t len, uint32_t maxTtl, uint32_t negTtl);
// Subtracts age seconds from every TTL (never below 0). Skips OPT records.
bool ageTtls(uint8_t* p, size_t len, uint32_t age);
// First PTR target in the answer section (for device names)
bool firstPtrName(const uint8_t* p, size_t len, char* out, size_t outMax);
// "85.1.168.192.in-addr.arpa" for 192.168.1.85
void reverseName(const uint8_t ip[4], char* out, size_t outMax);

// --------------------------------------------------------- DNS cache -----
class DnsCache {
public:
  struct Slot { uint64_t key; uint32_t storedMs, ttlMs, pos; uint16_t len, qtype; };
  // slots: power of two count. ring: byte buffer for the answers.
  void init(Slot* slots, uint32_t slotCount, uint8_t* ring, uint32_t ringBytes);
  void put(uint64_t key, uint16_t qtype, const uint8_t* resp, size_t len, uint32_t ttlSec, uint32_t nowMs);
  // Copies a fresh answer into out (ID untouched, TTLs aged). Returns length or 0.
  size_t get(uint64_t key, uint16_t qtype, uint32_t nowMs, uint8_t* out, size_t outMax);
  void flush();
  uint32_t entries(uint32_t nowMs) const;
  uint32_t hits = 0, misses = 0, stores = 0;
private:
  Slot*    slots_ = nullptr;
  uint32_t mask_ = 0;
  uint8_t* ring_ = nullptr;
  uint32_t ringBytes_ = 0;
  uint32_t writePos_ = 0;
  bool alive(const Slot& s, uint32_t nowMs) const;
};
static const size_t CACHE_MAX_ANSWER = 1232;   // bigger answers are not cached

// Cache key for a question (different qtypes never collide)
inline uint64_t questionKey(const char* name, size_t n, uint16_t qtype) {
  return fmix64(fnv1a64(name, n) ^ ((uint64_t)qtype << 40) ^ 0x9E3779B97F4A7C15ull);
}

// ----------------------------------------------------- Network checks ----
// RFC1918, loopback, link-local, CGNAT (100.64/10)
bool isLanV4(const uint8_t ip[4]);
// fe80::/10, fc00::/7, or same /64 as one of our prefixes (prefixes[i*8])
bool isLanV6(const uint8_t ip[16], const uint8_t* prefixes, int prefixCount);
// CSRF guard for form posts: Origin (or Referer) must be http://<host>
bool sameOrigin(const char* origin, const char* referer, const char* host);

}  // namespace core
