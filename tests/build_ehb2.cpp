// SPDX-License-Identifier: GPL-3.0-or-later
// Builds blocklist.bin from list files exactly like the board does
// (same parser, same ALLOWLIST from config.h, same 2-3 pass builder).
// Used to prove that tools/gen_blocklist.py writes identical files.
//   build_ehb2 out.bin list1.txt list2.txt ...
#include "../firmware/esphole_s3/core.h"
#include "../firmware/esphole_s3/config.h"
#include <cstdio>
#include <cstring>
#include <vector>

using namespace core;
struct Ctx { Builder* b; int pass; };

static void onDomain(void* p, const char* d, size_t n) {
  Ctx* c = (Ctx*)p;
  for (auto a : ALLOWLIST) if (domainMatch(d, a)) return;
  uint64_t k = domainKey(d, n);
  if (c->pass == 1) c->b->count(k); else c->b->place(k);
}

static void pass(Builder& b, int p, int argc, char** argv) {
  Ctx c{ &b, p };
  for (int i = 2; i < argc; i++) {
    FILE* f = fopen(argv[i], "rb");
    if (!f) { perror(argv[i]); continue; }
    char line[512]; size_t ll = 0; int ch;
    while ((ch = fgetc(f)) != EOF) {                    // same line handling as fetchSource()
      if (ch == '\n') { line[ll] = 0; parseListLine(line, onDomain, &c); ll = 0; }
      else if (ll < sizeof(line) - 1) line[ll++] = (char)ch;
    }
    if (ll) { line[ll] = 0; parseListLine(line, onDomain, &c); }
    fclose(f);
  }
}

int main(int argc, char** argv) {
  if (argc < 3) { fprintf(stderr, "usage: build_ehb2 out.bin lists...\n"); return 2; }
  std::vector<uint32_t> index(BUCKETS + 1), fill(BUCKETS), raw(BUCKETS), entries(LIST_CAP);
  Builder b;
  b.init(index.data(), fill.data(), raw.data(), entries.data(), LIST_CAP);
  pass(b, 1, argc, argv);
  b.beginPlace();
  pass(b, 2, argc, argv);
  uint32_t n = b.finish();
  if (b.needsRetry()) { b.beginRetry(); pass(b, 3, argc, argv); n = b.finish(); }
  if (!ehb2Validate(index.data(), entries.data(), n)) { fprintf(stderr, "invalid result\n"); return 1; }
  FILE* o = fopen(argv[1], "wb");
  uint8_t h[12] = { 'E', 'H', 'B', '2', 0, 0, 0, 0, (uint8_t)BUCKET_BITS, 0, 0, 0 };
  memcpy(h + 4, &n, 4);
  fwrite(h, 1, 12, o);
  fwrite(index.data(), 4, BUCKETS + 1, o);
  fwrite(entries.data(), 4, n, o);
  fclose(o);
  printf("wrote %s: %u domains (lost %u)\n", argv[1], n, b.lost());
  return 0;
}
