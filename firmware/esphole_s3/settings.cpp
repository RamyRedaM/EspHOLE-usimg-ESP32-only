// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// settings.cpp : saved settings (NVS), lifetime totals, your allow / block
// lists and device names (LittleFS), and the shared lock.
#include "esphole.h"
#include <Preferences.h>

// ================================================================= Lock ====
static SemaphoreHandle_t gLock = nullptr;
void lockInit() { if (!gLock) gLock = xSemaphoreCreateRecursiveMutex(); }
Lock::Lock()  { xSemaphoreTakeRecursive(gLock, portMAX_DELAY); }
Lock::~Lock() { xSemaphoreGiveRecursive(gLock); }

// ============================================================= Settings ====
Settings cfg;
static Preferences prefs;

void loadSettings() {
  prefs.begin("esphole", true);
  cfg.ssid        = prefs.getString("ssid", DEFAULT_WIFI_SSID);
  cfg.pass        = prefs.getString("pass", DEFAULT_WIFI_PASS);
  cfg.webPass     = prefs.getString("webpass", DEFAULT_WEB_PASS);
  cfg.ip          = prefs.getString("ip", "");
  cfg.gw          = prefs.getString("gw", "");
  cfg.mask        = prefs.getString("mask", "");
  cfg.autoUpdate  = prefs.getBool("autoupd", BLOCKLIST_AUTO_UPDATE_HOURS > 0);
  cfg.tzOffsetMin = prefs.getInt("tz", 0);
  cfg.lastUpdate  = prefs.getUInt("lastupd", 0);
  cfg.listFromUpload = prefs.getBool("fromup", false);
  prefs.end();
}

void saveSettings() {
  prefs.begin("esphole", false);
  prefs.putString("ssid", cfg.ssid);
  prefs.putString("pass", cfg.pass);
  prefs.putString("webpass", cfg.webPass);
  prefs.putString("ip", cfg.ip);
  prefs.putString("gw", cfg.gw);
  prefs.putString("mask", cfg.mask);
  prefs.end();
}

void saveAutoUpdate() { prefs.begin("esphole", false); prefs.putBool("autoupd", cfg.autoUpdate); prefs.end(); }
void saveTz()         { prefs.begin("esphole", false); prefs.putInt("tz", cfg.tzOffsetMin); prefs.end(); }
void saveLastUpdate() { prefs.begin("esphole", false); prefs.putUInt("lastupd", cfg.lastUpdate); prefs.end(); }
void saveListSource() { prefs.begin("esphole", false); prefs.putBool("fromup", cfg.listFromUpload); prefs.end(); }

void forgetWifi() {
  prefs.begin("esphole", false);
  prefs.remove("ssid"); prefs.remove("pass");
  prefs.remove("ip");   prefs.remove("gw"); prefs.remove("mask");
  prefs.end();
}

// ======================================================= Lifetime totals ====
uint64_t lifeQ0 = 0, lifeB0 = 0;

void loadLifetime() {
  prefs.begin("esphole", true);
  lifeQ0 = prefs.getULong64("lifeq", 0);
  lifeB0 = prefs.getULong64("lifeb", 0);
  prefs.end();
}

void saveLifetime() {
  uint64_t q, b;
  { Lock l; q = lifeQ0 + st.queries; b = lifeB0 + st.blocked; }
  prefs.begin("esphole", false);
  prefs.putULong64("lifeq", q);
  prefs.putULong64("lifeb", b);
  prefs.end();
}

// ========================================================== Your lists ====
static const int USER_MAX = 256;
static const int USER_LEN = 64;
struct UserList { char (*d)[USER_LEN]; int n; const char* path; };
static UserList uAllow = { nullptr, 0, "/allow.txt" };    // buffers live in PSRAM
static UserList uBlock = { nullptr, 0, "/block.txt" };

static void userLoadOne(UserList& u) {
  u.n = 0;
  File f = LittleFS.open(u.path, "r");
  if (!f) return;
  char line[USER_LEN + 8];
  while (f.available() && u.n < USER_MAX) {
    size_t r = f.readBytesUntil('\n', line, sizeof(line) - 1);
    line[r] = 0;
    char* s = line; while (*s == ' ' || *s == '\r') s++;
    char* e = s + strlen(s); while (e > s && (e[-1] == '\r' || e[-1] == ' ')) *--e = 0;
    if (strlen(s) >= USER_LEN) continue;
    char tmp[USER_LEN]; strcpy(tmp, s);
    if (core::normalizeDomain(tmp)) strcpy(u.d[u.n++], tmp);
  }
  f.close();
}

static bool userSaveOne(const UserList& u) {
  File f = LittleFS.open(u.path, "w");
  if (!f) return false;
  for (int i = 0; i < u.n; i++) { f.print(u.d[i]); f.print('\n'); }
  f.close();
  return true;
}

void userListsLoad() {
  Lock l;
  for (UserList* u : { &uAllow, &uBlock }) {
    if (u->d) continue;
    void* p = ps_malloc((size_t)USER_MAX * USER_LEN);
    if (!p) p = malloc((size_t)USER_MAX * USER_LEN);
    u->d = (char (*)[USER_LEN])p;
  }
  if (!uAllow.d || !uBlock.d) { Serial.println("[lists] out of memory"); return; }
  userLoadOne(uAllow);
  userLoadOne(uBlock);
  Serial.printf("[lists] yours: %d allowed, %d blocked\n", uAllow.n, uBlock.n);
}

static int userFind(const UserList& u, const char* d) {
  for (int i = 0; i < u.n; i++) if (strcmp(u.d[i], d) == 0) return i;
  return -1;
}

int userListMatch(const char* name) {
  for (int i = 0; i < uAllow.n; i++) if (core::domainMatch(name, uAllow.d[i])) return USER_ALLOW;
  for (int i = 0; i < uBlock.n; i++) if (core::domainMatch(name, uBlock.d[i])) return USER_BLOCK;
  return USER_NONE;
}

bool userListEdit(bool allow, bool add, const char* domain, String& err) {
  char d[USER_LEN];
  if (!domain || strlen(domain) >= USER_LEN) { err = "domain too long"; return false; }
  strcpy(d, domain);
  if (!core::normalizeDomain(d)) { err = "not a valid domain"; return false; }
  Lock l;
  if (!uAllow.d || !uBlock.d) { err = "out of memory"; return false; }
  UserList& u = allow ? uAllow : uBlock;
  UserList& other = allow ? uBlock : uAllow;
  int i = userFind(u, d);
  if (add) {
    if (i >= 0) return true;
    if (u.n >= USER_MAX) { err = "list is full (256)"; return false; }
    int j = userFind(other, d);                     // a domain is in one list only
    if (j >= 0) { memmove(other.d[j], other.d[j + 1], (size_t)(other.n - j - 1) * USER_LEN); other.n--; userSaveOne(other); }
    strcpy(u.d[u.n++], d);
  } else {
    if (i < 0) return true;
    memmove(u.d[i], u.d[i + 1], (size_t)(u.n - i - 1) * USER_LEN);
    u.n--;
  }
  if (!userSaveOne(u)) { err = "could not save"; return false; }
  return true;
}

void userListsJson(String& j) {
  j += "{\"allow\":[";
  for (int i = 0; i < uAllow.n; i++) { if (i) j += ","; jsonEscapeTo(j, uAllow.d[i]); }
  j += "],\"block\":[";
  for (int i = 0; i < uBlock.n; i++) { if (i) j += ","; jsonEscapeTo(j, uBlock.d[i]); }
  j += "]}";
}

uint32_t userListCount(bool allow) { return allow ? uAllow.n : uBlock.n; }

// ======================================================== Device names ====
static const int NAMES_N = 64;
struct NameEnt { IPAddress ip; char name[32]; bool user, used; };
static NameEnt names[NAMES_N];
static const char* NAMES_PATH = "/names.txt";

static NameEnt* nameSlot(const IPAddress& ip, bool create) {
  NameEnt* freeE = nullptr;
  for (auto& e : names) {
    if (e.used && e.ip == ip) return &e;
    if (!e.used && !freeE) freeE = &e;
  }
  if (!create) return nullptr;
  if (!freeE)                                         // full: drop an auto name
    for (auto& e : names) if (!e.user) { freeE = &e; break; }
  if (freeE) { freeE->used = true; freeE->ip = ip; freeE->name[0] = 0; freeE->user = false; }
  return freeE;
}

static void cleanLabel(char* dst, const char* src, size_t max) {
  size_t o = 0;
  for (size_t i = 0; src[i] && o < max - 1; i++) {
    char c = src[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
        c == '-' || c == '_' || c == ' ' || c == '.' || c == '\'') dst[o++] = c;
  }
  dst[o] = 0;
}

static void namesSave() {
  File f = LittleFS.open(NAMES_PATH, "w");
  if (!f) return;
  for (auto& e : names) if (e.used && e.user) { f.print(e.ip.toString()); f.print('\t'); f.print(e.name); f.print('\n'); }
  f.close();
}

void namesLoad() {
  Lock l;
  File f = LittleFS.open(NAMES_PATH, "r");
  if (!f) return;
  char line[96];
  while (f.available()) {
    size_t r = f.readBytesUntil('\n', line, sizeof(line) - 1);
    line[r] = 0;
    char* tab = strchr(line, '\t');
    if (!tab) continue;
    *tab = 0;
    IPAddress ip;
    if (!ip.fromString(line)) continue;
    NameEnt* e = nameSlot(ip, true);
    if (!e) break;
    cleanLabel(e->name, tab + 1, sizeof(e->name));
    e->user = true;
  }
  f.close();
}

const char* nameFor(const IPAddress& ip) {
  NameEnt* e = nameSlot(ip, false);
  return e ? e->name : "";
}

bool nameKnown(const IPAddress& ip) { NameEnt* e = nameSlot(ip, false); return e && e->name[0]; }

bool nameSetUser(const IPAddress& ip, const char* name) {
  Lock l;
  NameEnt* e = nameSlot(ip, true);
  if (!e) return false;
  cleanLabel(e->name, name, sizeof(e->name));
  e->user = e->name[0] != 0;
  if (!e->user) e->used = false;                     // empty name = forget it
  namesSave();
  return true;
}

void nameSetAuto(const IPAddress& ip, const char* name) {
  NameEnt* e = nameSlot(ip, true);
  if (!e || e->user) return;
  char first[32];
  size_t i = 0;
  for (; name[i] && name[i] != '.' && i < sizeof(first) - 1; i++) first[i] = name[i];   // "ramypc.lan" -> "ramypc"
  first[i] = 0;
  cleanLabel(e->name, first, sizeof(e->name));
}
