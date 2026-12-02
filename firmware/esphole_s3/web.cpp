// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  web.cpp : dashboard, JSON API, Wi-Fi pages, uploads, firmware update.
//
//  Security
//   * Every dashboard page and API needs the login (user admin), unless
//     PUBLIC_DASHBOARD is 1 (then viewing is open, actions still need it).
//   * Every action (POST) must come from the EspHOLE page itself: the
//     X-EspHOLE header (fetch) or a matching Origin / Referer (forms). A
//     malicious website cannot use the browser's saved login (CSRF).
// ============================================================================
#include "esphole.h"
#include <WebServer.h>
#include <Update.h>
#include "web_pages.h"

static WebServer web(80);
String scanOptions;

// ============================================================ helpers ====
String htmlEscape(const String& s) {
  String o; o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '<') o += "&lt;"; else if (c == '>') o += "&gt;";
    else if (c == '&') o += "&amp;"; else if (c == '"') o += "&quot;";
    else if (c == '\'') o += "&#39;";
    else o += c;
  }
  return o;
}

void jsonEscapeTo(String& j, const char* s) {
  j += '"';
  for (; s && *s; s++) {
    char c = *s;
    if (c == '"' || c == '\\') { j += '\\'; j += c; }
    else if (c == '<') j += "\\u003c";
    else if ((uint8_t)c < 0x20) { char b[8]; snprintf(b, sizeof(b), "\\u%04x", (uint8_t)c); j += b; }
    else j += c;
  }
  j += '"';
}

static bool authed() {
  if (web.authenticate(WEB_USER, cfg.webPass.c_str())) return true;
  web.requestAuthentication(BASIC_AUTH, "EspHOLE");
  return false;
}

static bool viewOk() { return PUBLIC_DASHBOARD ? true : authed(); }

static bool sameSite() {
  if (web.header("X-EspHOLE") == "1") return true;
  String o = web.header("Origin"), r = web.header("Referer"), h = web.header("Host");
  return core::sameOrigin(o.c_str(), r.c_str(), h.c_str());
}

static bool csrfOk() {
  if (sameSite()) return true;
  web.send(403, "text/plain", "Blocked: this request did not come from the EspHOLE page.");
  return false;
}

static bool adminOk() { return authed() && csrfOk(); }

static void sendJson(const String& j) {
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", j);
}

// =========================================================== Wi-Fi page ===
static String pageHead(const char* title) {
  String h = F("<!doctype html><html><head><meta charset='utf-8'>"
               "<meta name='viewport' content='width=device-width,initial-scale=1'><title>");
  h += title; h += F("</title><style>"); h += FPSTR(SETUP_CSS); h += F("</style></head><body>");
  return h;
}

void scanNetworks() {
  Serial.println("[wifi] scanning");
  int n = WiFi.scanNetworks();
  scanOptions = "";
  for (int i = 0; i < n; i++) {
    String s = WiFi.SSID(i);
    String e = htmlEscape(s);
    if (!s.length() || scanOptions.indexOf(String("value=\"") + e + "\"") >= 0) continue;
    scanOptions += String("<option value=\"") + e + "\">" + e + " (" + String(WiFi.RSSI(i)) + " dBm)</option>";
  }
  WiFi.scanDelete();
}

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
         "Only 2.4 GHz networks are visible to the ESP32.</p>");
  if (!inSetup) h += F("<p><a href='/'>Back to the dashboard</a></p>");
  h += F("</body></html>");
  return h;
}

static void handleSave() {
  String ssid = web.arg("ssid"); ssid.trim();
  if (!ssid.length()) ssid = web.arg("ssid_sel");
  if (!ssid.length() || ssid.length() > 32) { web.send(400, "text/plain", "Please choose a Wi-Fi network."); return; }
  String ip = web.arg("ip"); ip.trim();
  IPAddress test;
  if (ip.length() && (!test.fromString(ip) || test.type() != IPv4)) { web.send(400, "text/plain", "The fixed IP is not a valid IPv4 address."); return; }
  String wp = web.arg("webpass");
  if (wp.length() && wp.length() < 4) { web.send(400, "text/plain", "The dashboard password needs at least 4 characters."); return; }

  if (ssid != cfg.ssid || ip != cfg.ip) { cfg.gw = ""; cfg.mask = ""; }   // learn again
  cfg.ssid = ssid;
  if (web.arg("pass").length()) cfg.pass = web.arg("pass");
  cfg.ip = ip;
  if (wp.length()) cfg.webPass = wp;
  saveSettings();

  String h = pageHead("Saved");
  h += F("<h1>Saved</h1><p>EspHOLE is restarting and joining <b>");
  h += htmlEscape(ssid);
  h += F("</b>.</p><p>Reconnect your phone to your home Wi-Fi, then open <b>http://esphole.local</b>");
  if (ip.length()) { h += F(" or <b>http://"); h += htmlEscape(ip); h += F("</b>"); }
  h += F(".</p><p class='note'>If the LED goes back to slow cyan, the password was wrong: join EspHOLE-Setup again.</p></body></html>");
  web.send(200, "text/html", h);
  saveLifetime();
  historySave();
  delay(1500);
  ESP.restart();
}

// ================================================================ API =====
static void handleStats() {
  if (!viewOk()) return;
  String j; j.reserve(2600);
  j = "{";
  {
    Lock l;
    statsJson(j);
    listStatusJson(j);
    dnsJson(j);
  }
  j += ",\"heap\":";     j += ESP.getFreeHeap();
  j += ",\"psFree\":";   j += ESP.getFreePsram();
  j += ",\"psTotal\":";  j += ESP.getPsramSize();
  j += ",\"fsUsed\":";   j += (uint32_t)LittleFS.usedBytes();
  j += ",\"fsTotal\":";  j += (uint32_t)LittleFS.totalBytes();
  j += ",\"ip\":\"";     j += WiFi.localIP().toString(); j += "\"";
#if ENABLE_IPV6
  IPAddress g6 = WiFi.globalIPv6(), l6 = WiFi.linkLocalIPv6();
  j += ",\"ip6g\":\"";   if (!(g6 == IPAddress(IPv6))) j += g6.toString(); j += "\"";
  j += ",\"ip6ll\":\"";  if (!(l6 == IPAddress(IPv6))) j += l6.toString(); j += "\"";
#endif
  j += ",\"ssid\":";     jsonEscapeTo(j, WiFi.SSID().c_str());
  j += ",\"rssi\":";     j += wifiRssi();
  j += ",\"fw\":\"" FW_VERSION "\"";
  j += ",\"timeOk\":";   j += timeSynced() ? "true" : "false";
  j += ",\"now\":";      j += utcNow();
  j += ",\"tz\":";       j += cfg.tzOffsetMin;
  j += "}";
  sendJson(j);
}

static void handleDetails() {
  if (!viewOk()) return;
  String j; j.reserve(16000);
  {
    Lock l;
    detailsJson(j);
    j += ",\"lists\":";
    userListsJson(j);
  }
  j += "}";
  sendJson(j);
}

static void handleCheck() {
  if (!viewOk()) return;
  char d[256];
  String a = web.arg("d"); a.trim();
  if (a.length() >= sizeof(d)) { web.send(400, "text/plain", "too long"); return; }
  strcpy(d, a.c_str());
  if (!core::normalizeDomain(d)) { sendJson("{\"blocked\":false,\"why\":\"not a valid domain\"}"); return; }
  int dec;
  { Lock l; dec = blockDecision(d); }
  static const char* why[] = { "allowed", "blocked by the blocklist", "blocked by your list", "allowed by your list" };
  String j = "{\"blocked\":";
  j += (dec == DEC_BLOCK_LIST || dec == DEC_BLOCK_USER) ? "true" : "false";
  j += ",\"why\":\""; j += why[dec]; j += paused ? " (blocking is paused)" : ""; j += "\"}";
  sendJson(j);
}

static void handleListEdit() {
  if (!adminOk()) return;
  String l = web.arg("l"), op = web.arg("op"), d = web.arg("d"), err;
  if ((l != "allow" && l != "block") || (op != "add" && op != "del")) { web.send(400, "text/plain", "bad request"); return; }
  d.trim();
  if (!userListEdit(l == "allow", op == "add", d.c_str(), err)) { web.send(400, "text/plain", err); return; }
  sendJson("{\"ok\":true}");
}

static void handleName() {
  if (!adminOk()) return;
  IPAddress ip;
  if (!ip.fromString(web.arg("ip"))) { web.send(400, "text/plain", "bad IP"); return; }
  String n = web.arg("n"); n.trim();
  if (n.length() > 31) n = n.substring(0, 31);
  if (!nameSetUser(ip, n.c_str())) { web.send(500, "text/plain", "name table full"); return; }
  sendJson("{\"ok\":true}");
}

// ============================================================= uploads ===
static bool upOk = false;
static String upMsg;

static void blocklistUploadData() {
  HTTPUpload& up = web.upload();
  if (up.status == UPLOAD_FILE_START) {
    upMsg = "";
    upOk = web.authenticate(WEB_USER, cfg.webPass.c_str()) && sameSite();
    if (!upOk) { upMsg = "not allowed"; return; }
    upOk = listUploadBegin(upMsg);
  } else if (up.status == UPLOAD_FILE_WRITE) {
    if (upOk && !listUploadWrite(up.buf, up.currentSize)) { upOk = false; upMsg = "flash full or write error"; listUploadEnd(true, upMsg); upMsg = "flash full or write error"; }
  } else if (up.status == UPLOAD_FILE_END) {
    if (upOk) upOk = listUploadEnd(false, upMsg);
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    if (upOk) listUploadEnd(true, upMsg);
    upOk = false;
  }
}

static void blocklistUploadDone() {
  if (upMsg == "not allowed") { if (authed()) web.send(403, "text/plain", "Blocked: not from the EspHOLE page."); return; }
  web.send(upOk ? 200 : 400, "text/plain", upMsg.length() ? upMsg : String(upOk ? "ok" : "upload failed"));
}

static bool fwFirst = false;

static void firmwareData() {
  HTTPUpload& up = web.upload();
  if (up.status == UPLOAD_FILE_START) {
    upMsg = "";
    upOk = web.authenticate(WEB_USER, cfg.webPass.c_str()) && sameSite();
    if (!upOk) { upMsg = "not allowed"; return; }
    fwFirst = true;
    Serial.printf("[ota] receiving %s\n", up.filename.c_str());
    if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) { upOk = false; upMsg = "cannot start the update"; }
  } else if (up.status == UPLOAD_FILE_WRITE && upOk) {
    if (fwFirst) {
      fwFirst = false;
      // An app image starts with 0xE9 and has the app description magic
      // 0xABCD5432 at byte 32. The full 0x0 image (bootloader) does not.
      const uint8_t* b = up.buf;
      bool app = up.currentSize > 40 && b[0] == 0xE9 && b[32] == 0x32 && b[33] == 0x54 && b[34] == 0xCD && b[35] == 0xAB;
      if (!app) { Update.abort(); upOk = false; upMsg = "This is not the app file. Use esphole_app_0x10000.bin (not the full 0x0 image)."; return; }
    }
    if (Update.write(up.buf, up.currentSize) != up.currentSize) { Update.abort(); upOk = false; upMsg = "write failed"; }
  } else if (up.status == UPLOAD_FILE_END && upOk) {
    if (!Update.end(true)) { upOk = false; upMsg = String("update failed: ") + Update.errorString(); }
  } else if (up.status == UPLOAD_FILE_ABORTED) {
    if (upOk) Update.abort();
    upOk = false; upMsg = "upload cancelled";
  }
}

static void firmwareDone() {
  if (upMsg == "not allowed") { if (authed()) web.send(403, "text/plain", "Blocked: not from the EspHOLE page."); return; }
  if (!upOk) { web.send(400, "text/plain", upMsg.length() ? upMsg : String("update failed")); return; }
  web.send(200, "text/plain", "Firmware installed. EspHOLE is restarting, reload this page in 20 seconds.");
  Serial.println("[ota] success, restarting");
  saveLifetime();
  historySave();
  delay(1000);
  ESP.restart();
}

// ============================================================== routes ===
static const char* HEADERS[] = { "Origin", "Referer", "Host", "X-EspHOLE" };

void webStartNormal() {
  web.collectHeaders(HEADERS, 4);
  web.on("/", HTTP_GET, [] { if (viewOk()) { web.sendHeader("Cache-Control", "no-store"); web.send_P(200, "text/html", DASH_HTML); } });
  web.on("/api/stats", HTTP_GET, handleStats);
  web.on("/api/details", HTTP_GET, handleDetails);
  web.on("/api/check", HTTP_GET, handleCheck);
  web.on("/api/list", HTTP_POST, handleListEdit);
  web.on("/api/name", HTTP_POST, handleName);
  web.on("/api/pause", HTTP_POST, [] {
    if (!adminOk()) return;
    paused = !paused;
    sendJson(paused ? "{\"paused\":true}" : "{\"paused\":false}");
  });
  web.on("/api/update", HTTP_POST, [] {
    if (!adminOk()) return;
    bool ok = listStartUpdate(web.arg("force") == "1");
    sendJson(ok ? "{\"started\":true}" : "{\"started\":false}");
  });
  web.on("/api/autoupdate", HTTP_POST, [] {
    if (!adminOk()) return;
    cfg.autoUpdate = !cfg.autoUpdate;
    saveAutoUpdate();
    sendJson(cfg.autoUpdate ? "{\"auto\":true}" : "{\"auto\":false}");
  });
  web.on("/api/tz", HTTP_POST, [] {
    if (!adminOk()) return;
    long m = web.arg("m").toInt();
    if (m < -840 || m > 840) { web.send(400, "text/plain", "bad offset"); return; }
    if (m != cfg.tzOffsetMin) { cfg.tzOffsetMin = (int32_t)m; saveTz(); }
    sendJson("{\"ok\":true}");
  });
  web.on("/api/resetstats", HTTP_POST, [] {
    if (!adminOk()) return;
    statsReset();
    sendJson("{\"ok\":true}");
  });
  web.on("/api/restart", HTTP_POST, [] {
    if (!adminOk()) return;
    sendJson("{\"ok\":true}");
    saveLifetime(); historySave();
    delay(500); ESP.restart();
  });
  web.on("/wifi", HTTP_GET, [] {
    if (!authed()) return;
    if (!scanOptions.length()) scanNetworks();
    web.send(200, "text/html", wifiForm(false));
  });
  web.on("/rescan", HTTP_GET, [] {
    if (!authed()) return;
    scanNetworks();
    web.sendHeader("Location", "/wifi"); web.send(302);
  });
  web.on("/save", HTTP_POST, [] { if (adminOk()) handleSave(); });
  web.on("/upload", HTTP_POST, blocklistUploadDone, blocklistUploadData);
  web.on("/api/firmware", HTTP_POST, firmwareDone, firmwareData);
  web.onNotFound([] { web.send(404, "text/plain", "not found"); });
  web.begin();
}

void webStartPortal() {
  web.collectHeaders(HEADERS, 4);
  web.on("/", HTTP_GET, [] { web.send(200, "text/html", wifiForm(true)); });
  web.on("/save", HTTP_POST, [] { if (csrfOk()) handleSave(); });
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

void webTick() { web.handleClient(); }
