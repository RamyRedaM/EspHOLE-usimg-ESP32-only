// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  esphole.h : shared declarations between the firmware modules
//
//    main.cpp       setup() / loop()
//    core.cpp       pure logic (hashing, list format, packets, cache, checks)
//    net_dns.cpp    DNS server: packet pool, DNS task, upstream, cache, names
//    blocklist.cpp  list memory, load / save, download (2-3 passes), schedule
//    stats.cpp      counters, charts, top lists, devices, query log
//    settings.cpp   saved settings, lifetime totals, your lists, device names
//    web.cpp        dashboard, JSON API, login, CSRF guard, uploads, OTA
//    wifi_ui.cpp    Wi-Fi, setup portal, time (NTP), RGB LED, BOOT button
//
//  Threads: loop() (web, Wi-Fi, LED), the DNS task, the list download task.
//  Everything shared between them is protected by one recursive lock:
//  create a Lock object for the duration of the access.
// ============================================================================
#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <LittleFS.h>
#include "config.h"
#include "core.h"

#define FW_VERSION "S3-3.0"

// ------------------------------------------------------------------ Lock ----
void lockInit();
struct Lock { Lock(); ~Lock(); Lock(const Lock&) = delete; Lock& operator=(const Lock&) = delete; };

// ------------------------------------------------------------- settings ----
struct Settings {
  String   ssid, pass, webPass, ip, gw, mask;
  bool     autoUpdate = true;
  int32_t  tzOffsetMin = 0;      // JavaScript getTimezoneOffset(): Dubai = -240
  uint32_t lastUpdate = 0;       // UTC seconds of the last list update (0 = unknown)
  bool     listFromUpload = false;  // the saved list came from a blocklist.bin upload
};
extern Settings cfg;
void loadSettings();
void saveSettings();
void saveAutoUpdate();
void saveTz();
void saveLastUpdate();
void saveListSource();
void forgetWifi();

extern uint64_t lifeQ0, lifeB0;  // totals from before this boot
void loadLifetime();
void saveLifetime();

// Your own lists (dashboard). Return codes for userListMatch().
enum { USER_NONE = 0, USER_ALLOW = 1, USER_BLOCK = 2 };
void userListsLoad();
int  userListMatch(const char* name);                   // lock held
bool userListEdit(bool allow, bool add, const char* domain, String& err);
void userListsJson(String& j);                          // lock held
uint32_t userListCount(bool allow);

// Device names: yours (saved) win over names learned from the router
void namesLoad();
const char* nameFor(const IPAddress& ip);               // lock held, "" if none
bool nameSetUser(const IPAddress& ip, const char* name);
void nameSetAuto(const IPAddress& ip, const char* name);
bool nameKnown(const IPAddress& ip);

// ------------------------------------------------------------ blocklist ----
enum { DEC_ALLOW = 0, DEC_BLOCK_LIST = 1, DEC_BLOCK_USER = 2, DEC_ALLOW_USER = 3 };
extern volatile bool paused;
void listInit();                                         // reserve PSRAM, load the saved list
int  blockDecision(const char* name);                    // lock held; ignores pause
bool listContains(const char* name);                     // lock held
void listTick();                                         // loop(): finish downloads, schedule
bool listStartUpdate(bool force);
void listStatusJson(String& j);                          // lock held
uint32_t listCount();
// Blocklist upload (web.cpp): begin / write / end
bool listUploadBegin(String& err);
bool listUploadWrite(const uint8_t* data, size_t len);
bool listUploadEnd(bool aborted, String& msg);

// ---------------------------------------------------------------- stats ----
enum { ACT_FORWARD = 0, ACT_CACHE = 1, ACT_BLOCK_LIST = 2, ACT_BLOCK_USER = 3 };
struct Stats {
  uint32_t queries, blocked, blockedUser, allowedUser, forwarded, answered, cached;
  uint32_t timeouts, evicted, refused, malformed, servfail;
};
extern Stats st;
extern float avgUpMs;
extern uint32_t maxUpMs;
void statsInit();
void statQuery(const char* name, const IPAddress& ip, uint16_t qtype, uint8_t action, bool allowedByUser);
void statAnswer(uint32_t ms);
void statsAdvance();
void statsJson(String& j);                               // lock held
void detailsJson(String& j);                             // lock held
void statsReset();
void historySave();
void historyRestore();                                   // once the time is known
uint32_t uptimeSec();

// --------------------------------------------------------------- DNS ------
void dnsStart();                                         // after Wi-Fi is up
void dnsJson(String& j);                                 // lock held
void dnsCacheFlush();
bool dnsRunning();

// ------------------------------------------------------------- Wi-Fi / UI ----
extern bool setupMode;
bool wifiConnect();
void wifiStartSetup();
void wifiTick();
int  wifiRssi();                                         // last valid value
bool timeSynced();
uint32_t utcNow();                                       // 0 if not synced
void ledTick();
void buttonTick();
extern volatile uint32_t blockLedUntil;
extern volatile bool dlBusy;                             // LED: list downloading

// ------------------------------------------------------------------ web ----
void webStartNormal();
void webStartPortal();
void webTick();
extern String scanOptions;
void scanNetworks();
String htmlEscape(const String& s);
void jsonEscapeTo(String& j, const char* s);             // adds "...", escaped
