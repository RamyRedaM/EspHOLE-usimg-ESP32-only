// SPDX-License-Identifier: GPL-3.0-or-later
// Host unit tests for firmware/esphole_s3/core.cpp
// Build + run:  make -C tests        (optional real lists: make -C tests LISTS="a.txt b.txt")
#include "../firmware/esphole_s3/core.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <set>
#include <string>
#include <vector>
#include <random>
#include <algorithm>

using namespace core;
static int fails = 0, checks = 0;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

// ---------------------------------------------------------------- helpers
static std::vector<uint8_t> makeQuery(const char* name, uint16_t qtype, uint16_t id = 0x1234) {
  uint8_t b[300]; size_t n = buildQuery(id, name, qtype, b, sizeof b);
  return std::vector<uint8_t>(b, b + n);
}
static void put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x >> 8); v.push_back(x & 0xFF); }
static void put32(std::vector<uint8_t>& v, uint32_t x) { put16(v, x >> 16); put16(v, x & 0xFFFF); }
// Response with an A answer (compressed name), optional SOA authority, optional OPT
static std::vector<uint8_t> makeResponse(const char* name, uint16_t qtype, int rcode, int answers,
                                         uint32_t ttl, bool soa, uint32_t soaTtl, bool opt, bool tc = false) {
  std::vector<uint8_t> v = makeQuery(name, qtype);
  v[2] = 0x81 | (tc ? 0x02 : 0); v[3] = 0x80 | rcode;
  v[6] = 0; v[7] = answers; v[8] = 0; v[9] = soa ? 1 : 0; v[10] = 0; v[11] = opt ? 1 : 0;
  for (int i = 0; i < answers; i++) {
    put16(v, 0xC00C); put16(v, 1); put16(v, 1); put32(v, ttl + i * 10); put16(v, 4);
    v.push_back(1); v.push_back(2); v.push_back(3); v.push_back(4 + i);
  }
  if (soa) {   // SOA for the parent: name = pointer, rdata = 2 root names + 5 x u32
    put16(v, 0xC00C); put16(v, 6); put16(v, 1); put32(v, soaTtl); put16(v, 2 + 20);
    v.push_back(0); v.push_back(0); for (int i = 0; i < 5; i++) put32(v, 900);
  }
  if (opt) { v.push_back(0); put16(v, 41); put16(v, 1232); put32(v, 0x00008000); put16(v, 0); }
  return v;
}

// ------------------------------------------------------------- tests ----
static void testHashing() {
  CHECK(fnv1a64("a", 1) == 0xaf63dc4c8601ec8cull);          // published FNV-1a 64 vector
  CHECK(fnv1a32("a", 1) == 0xe40c292cu);                    // published FNV-1a 32 vector
  uint64_t k = domainKey("ads.example.com", 15);
  CHECK(k < (1ull << 46));
  CHECK(keyBucket(k) < BUCKETS);
  CHECK(domainKey("ads.example.com", 15) == k);             // deterministic
}

static void testDomainText() {
  CHECK(domainMatch("a.b.example.com", "example.com"));
  CHECK(domainMatch("example.com", "example.com"));
  CHECK(!domainMatch("badexample.com", "example.com"));
  CHECK(!domainMatch("com", "example.com"));
  CHECK(validDomain("ads.example.com", 15));
  CHECK(!validDomain("1.2.3.4", 7));
  CHECK(!validDomain("localhost", 9));
  CHECK(!validDomain("a..b.com", 8));
  CHECK(!validDomain("ex ample.com", 12));
  char d1[] = "ADS.Example.COM.";
  CHECK(normalizeDomain(d1) == 15 && strcmp(d1, "ads.example.com") == 0);

  std::vector<std::string> got;
  auto cb = [](void* ctx, const char* d, size_t n) { ((std::vector<std::string>*)ctx)->push_back(std::string(d, n)); };
  const char* lines[] = { "0.0.0.0 ads.example.com tracker.example.net # comment",
                          "127.0.0.1 localhost", "plain.example.org", "||adblock.example.com^",
                          "||cosmetic.example.com^$third-party", "! comment", "[Adblock Plus]",
                          "# full comment", "   ", "::1 ip6-localhost", "0.0.0.0 0.0.0.0",
                          "  Spaced.Example.COM  " };
  for (const char* l : lines) { char buf[200]; strcpy(buf, l); parseListLine(buf, cb, &got); }
  std::vector<std::string> want = { "ads.example.com", "tracker.example.net", "plain.example.org",
                                    "adblock.example.com", "spaced.example.com" };
  CHECK(got == want);
}

struct Collect { std::vector<std::string> v; };
static void collectCb(void* ctx, const char* d, size_t n) { ((Collect*)ctx)->v.push_back(std::string(d, n)); }

static void testBuilder(const std::vector<std::string>& domains, uint32_t cap, const char* label) {
  std::set<uint64_t> keys;
  for (auto& d : domains) keys.insert(domainKey(d.c_str(), d.size()));
  std::vector<uint32_t> index(BUCKETS + 1), fill(BUCKETS), raw(BUCKETS), entries(cap);
  Builder b;
  b.init(index.data(), fill.data(), raw.data(), entries.data(), cap);
  for (auto& d : domains) b.count(domainKey(d.c_str(), d.size()));
  b.beginPlace();
  for (auto& d : domains) b.place(domainKey(d.c_str(), d.size()));
  uint32_t n = b.finish();
  int passes = 2;
  if (b.needsRetry()) {
    uint32_t firstLost = b.lost();
    b.beginRetry();
    for (auto& d : domains) b.place(domainKey(d.c_str(), d.size()));
    n = b.finish();
    passes = 3;
    printf("  builder[%s]: pass 2 lost %u, pass 3 lost %u\n", label, firstLost, b.lost());
  }
  ListView v{ index.data(), entries.data(), n };
  CHECK(ehb2Validate(index.data(), entries.data(), n));
  uint32_t found = 0;
  for (uint64_t k : keys) if (listHasKey(v, k)) found++;
  printf("  builder[%s]: raw %zu, unique keys %zu, stored %u, found %u, passes %d\n",
         label, domains.size(), keys.size(), n, found, passes);
  CHECK(found == n);                                   // everything stored is findable
  CHECK(n <= cap);
  if (keys.size() <= cap) CHECK(n >= keys.size() * 995 / 1000);   // at most 0.5% lost even with heavy dups
  if (domains.size() <= cap) { CHECK(n == keys.size()); }
  if (keys.size() > cap) CHECK(n >= cap * 88 / 100);             // too big: most of the space used

  // False positives: random names never in the list
  std::mt19937_64 rng(42);
  const int TRIES = 2000000;
  uint32_t fp46 = 0, fp32 = 0;
  std::vector<uint32_t> legacy;
  for (auto& d : domains) legacy.push_back(fnv1a32(d.c_str(), d.size()));
  std::sort(legacy.begin(), legacy.end());
  legacy.erase(std::unique(legacy.begin(), legacy.end()), legacy.end());
  ListView lv{ nullptr, legacy.data(), (uint32_t)legacy.size() };
  char name[64];
  for (int i = 0; i < TRIES; i++) {
    int len = snprintf(name, sizeof name, "zz%llx.not-a-real-host-%d.test", (unsigned long long)rng(), i);
    if (listHasKey(v, domainKey(name, len))) fp46++;
    if (listHasHash32(lv, fnv1a32(name, len))) fp32++;
  }
  printf("  false positives in %d random lookups: new 46-bit format %u, old 32-bit format %u\n", TRIES, fp46, fp32);
  CHECK(fp46 <= 2);
}

static void testBuilderSynthetic() {
  std::vector<std::string> d;
  for (int i = 0; i < 60000; i++) d.push_back("host" + std::to_string(i) + ".ads.example.com");
  for (int i = 0; i < 20000; i++) d.push_back("host" + std::to_string(i) + ".ads.example.com");   // duplicates
  testBuilder(d, 70000, "synthetic, dups > cap");     // raw 80k > cap 70k, unique 60k
  testBuilder(d, 40000, "synthetic, too big");        // unique 60k > cap 40k: must cut, never lie
}

static void testPackets() {
  auto q = makeQuery("Ads.Example.com", 1);
  char name[256]; uint16_t qt = 0, qc = 0;
  size_t qend = parseQuestion(q.data(), q.size(), name, sizeof name, qt, qc);
  CHECK(qend == q.size()); CHECK(strcmp(name, "ads.example.com") == 0); CHECK(qt == 1 && qc == 1);
  // blocked A answer
  uint8_t out[512];
  size_t n = buildBlocked(q.data(), qend, 1, 300, out, sizeof out);
  CHECK(n == qend + 16);
  CHECK(out[0] == 0x12 && out[1] == 0x34 && (out[2] & 0x80) && out[7] == 1);
  CHECK(cacheTtl(out, n, 3600, 60) == 300);
  // blocked HTTPS: NOERROR, no answer
  auto q65 = makeQuery("ads.example.com", 65);
  qend = parseQuestion(q65.data(), q65.size(), name, sizeof name, qt, qc);
  n = buildBlocked(q65.data(), qend, 65, 300, out, sizeof out);
  CHECK(n == qend && out[7] == 0);
  // truncated / malformed questions
  CHECK(parseQuestion(q.data(), 14, name, sizeof name, qt, qc) == 0);
  uint8_t bad[20] = { 0 }; bad[12] = 0xC0; CHECK(parseQuestion(bad, sizeof bad, name, sizeof name, qt, qc) == 0);

  // cacheTtl
  auto r = makeResponse("www.example.com", 1, 0, 2, 120, false, 0, true);
  CHECK(cacheTtl(r.data(), r.size(), 3600, 60) == 120);
  CHECK(cacheTtl(r.data(), r.size(), 100, 60) == 100);                   // capped
  auto nx = makeResponse("nx.example.com", 1, 3, 0, 0, true, 900, false);
  CHECK(cacheTtl(nx.data(), nx.size(), 3600, 300) == 300);               // negative capped
  auto nx2 = makeResponse("nx.example.com", 1, 3, 0, 0, true, 30, false);
  CHECK(cacheTtl(nx2.data(), nx2.size(), 3600, 300) == 30);
  auto nodata = makeResponse("v6.example.com", 28, 0, 0, 0, false, 0, false);
  CHECK(cacheTtl(nodata.data(), nodata.size(), 3600, 60) == 60);
  auto sf = makeResponse("x.example.com", 1, 2, 0, 0, false, 0, false);
  CHECK(cacheTtl(sf.data(), sf.size(), 3600, 60) == 0);                 // SERVFAIL never
  auto tc = makeResponse("x.example.com", 1, 0, 1, 100, false, 0, false, true);
  CHECK(cacheTtl(tc.data(), tc.size(), 3600, 60) == 0);                  // truncated never
  auto zero = makeResponse("x.example.com", 1, 0, 1, 0, false, 0, false);
  CHECK(cacheTtl(zero.data(), zero.size(), 3600, 60) == 0);

  // ageTtls: answers aged, OPT untouched
  auto a = makeResponse("www.example.com", 1, 0, 2, 120, false, 0, true);
  CHECK(ageTtls(a.data(), a.size(), 50));
  CHECK(cacheTtl(a.data(), a.size(), 3600, 60) == 70);
  CHECK(a[a.size() - 6] == 0x00 && a[a.size() - 5] == 0x00 && a[a.size() - 4] == 0x80);   // OPT flags kept
  CHECK(ageTtls(a.data(), a.size(), 1000));
  CHECK(cacheTtl(a.data(), a.size(), 3600, 60) == 0);

  // names: readName with compression, PTR answer
  std::vector<uint8_t> p = makeQuery("85.1.168.192.in-addr.arpa", 12);
  p[2] = 0x81; p[3] = 0x80; p[7] = 1;
  put16(p, 0xC00C); put16(p, 12); put16(p, 1); put32(p, 60);
  std::vector<uint8_t> rd = { 6, 'R','a','m','y','P','C', 3, 'l','a','n', 0 };
  put16(p, rd.size()); p.insert(p.end(), rd.begin(), rd.end());
  char host[64];
  CHECK(firstPtrName(p.data(), p.size(), host, sizeof host) && strcmp(host, "ramypc.lan") == 0);
  uint8_t ip[4] = { 192, 168, 1, 85 }; char rev[64]; reverseName(ip, rev, sizeof rev);
  CHECK(strcmp(rev, "85.1.168.192.in-addr.arpa") == 0);
  uint8_t loop[16] = { 0 }; loop[12] = 0xC0; loop[13] = 12;              // pointer to itself
  CHECK(!readName(loop, sizeof loop, 12, host, sizeof host));
}

static void testCache() {
  static DnsCache::Slot slots[64];
  static uint8_t ring[4096];
  DnsCache c; c.init(slots, 64, ring, sizeof ring);
  auto r = makeResponse("www.example.com", 1, 0, 1, 100, false, 0, false);
  uint64_t k = questionKey("www.example.com", 15, 1);
  uint8_t out[1500];
  CHECK(c.get(k, 1, 0, out, sizeof out) == 0);
  c.put(k, 1, r.data(), r.size(), 100, 1000);
  size_t n = c.get(k, 1, 1000 + 30000, out, sizeof out);                  // 30 s later
  CHECK(n == r.size());
  CHECK(cacheTtl(out, n, 3600, 60) == 70);                               // TTL aged
  CHECK(c.get(k, 28, 2000, out, sizeof out) == 0);                       // other qtype
  CHECK(c.get(k, 1, 1000 + 100000, out, sizeof out) == 0);               // expired
  CHECK(c.get(k, 1, 0xFFFFFF00u, out, sizeof out) == 0);                 // far future
  // ring overwrite: fill with many answers, the oldest becomes invalid
  c.flush();
  c.put(k, 1, r.data(), r.size(), 1000, 0);
  for (int i = 0; i < 200; i++) {
    char nm[40]; int l = snprintf(nm, sizeof nm, "h%d.example.com", i);
    c.put(questionKey(nm, l, 1), 1, r.data(), r.size(), 1000, 0);
  }
  CHECK(c.get(k, 1, 10, out, sizeof out) == 0);                          // overwritten
  CHECK(c.entries(10) > 0);
  // wrap-around of millis()
  c.flush();
  c.put(k, 1, r.data(), r.size(), 100, 0xFFFFF000u);
  CHECK(c.get(k, 1, 0x00000100u, out, sizeof out) == r.size());          // 4.3 s later, across wrap
}

static void testChecks() {
  uint8_t a[4] = { 192, 168, 1, 5 }, b[4] = { 8, 8, 8, 8 }, c4[4] = { 172, 31, 0, 1 }, d[4] = { 172, 32, 0, 1 };
  CHECK(isLanV4(a)); CHECK(!isLanV4(b)); CHECK(isLanV4(c4)); CHECK(!isLanV4(d));
  uint8_t ll[16] = { 0xfe, 0x80 }, ula[16] = { 0xfd, 0x12 }, glob[16] = { 0x20, 0x01, 0x08, 0xf8, 0x14, 0x25, 0xa6, 0xca, 1 };
  uint8_t pre[8] = { 0x20, 0x01, 0x08, 0xf8, 0x14, 0x25, 0xa6, 0xca };
  CHECK(isLanV6(ll, nullptr, 0)); CHECK(isLanV6(ula, nullptr, 0));
  CHECK(!isLanV6(glob, nullptr, 0)); CHECK(isLanV6(glob, pre, 1));
  CHECK(sameOrigin("http://192.168.1.53", nullptr, "192.168.1.53"));
  CHECK(sameOrigin("http://ESPHOLE.local", nullptr, "esphole.local"));
  CHECK(!sameOrigin("http://evil.com", nullptr, "192.168.1.53"));
  CHECK(!sameOrigin("http://192.168.1.53.evil.com", nullptr, "192.168.1.53"));
  CHECK(!sameOrigin("null", nullptr, "192.168.1.53"));
  CHECK(sameOrigin(nullptr, "http://192.168.1.53/wifi", "192.168.1.53"));
  CHECK(!sameOrigin(nullptr, "http://192.168.1.530/x", "192.168.1.53"));
  CHECK(sameOrigin(nullptr, nullptr, "192.168.1.53"));
}

static void fuzz() {
  std::mt19937 rng(7);
  uint8_t buf[600], out[1500]; char name[256]; uint16_t qt, qc;
  for (int i = 0; i < 300000; i++) {
    size_t len = rng() % sizeof buf;
    for (size_t j = 0; j < len; j++) buf[j] = (uint8_t)rng();
    if (len > 12 && (rng() & 1)) { buf[4] = 0; buf[5] = 1; buf[6] = 0; buf[7] = rng() % 4; }
    parseQuestion(buf, len, name, sizeof name, qt, qc);
    cacheTtl(buf, len, 3600, 60);
    ageTtls(buf, len, 5);
    firstPtrName(buf, len, name, sizeof name);
    if (len > 12) readName(buf, len, 12, name, sizeof name);
    size_t qe = parseQuestion(buf, len, name, sizeof name, qt, qc);
    if (qe) buildBlocked(buf, qe, qt, 300, out, sizeof out);
  }
  CHECK(true);
}

int main(int argc, char** argv) {
  testHashing(); testDomainText(); testPackets(); testCache(); testChecks(); fuzz();
  testBuilderSynthetic();
  if (argc > 1) {                                   // real lists given on the command line
    Collect col; char line[1024];
    for (int i = 1; i < argc; i++) {
      FILE* f = fopen(argv[i], "r");
      if (!f) { printf("cannot open %s\n", argv[i]); continue; }
      while (fgets(line, sizeof line, f)) { size_t l = strlen(line); if (l && line[l - 1] == '\n') line[l - 1] = 0; parseListLine(line, collectCb, &col); }
      fclose(f);
    }
    testBuilder(col.v, 340000, "real lists");
  }
  printf("%d checks, %d failures\n", checks, fails);
  return fails ? 1 : 0;
}
