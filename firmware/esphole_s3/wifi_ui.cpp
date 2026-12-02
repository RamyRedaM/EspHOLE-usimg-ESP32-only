// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// wifi_ui.cpp : Wi-Fi (with IPv6), setup portal, internet time, RGB LED,
// BOOT button. Runs in loop().
#include "esphole.h"
#include <DNSServer.h>
#include <ESPmDNS.h>
#include <time.h>

bool setupMode = false;
volatile uint32_t blockLedUntil = 0;
static DNSServer captiveDns;
static uint32_t wifiLostAt = 0;
static int lastGoodRssi = -127;
static bool ntpStarted = false;

// ================================================================ time ====
bool timeSynced() { return time(nullptr) > 1700000000; }      // after Nov 2023
uint32_t utcNow() { time_t t = time(nullptr); return t > 1700000000 ? (uint32_t)t : 0; }

static void startNtp() {
  if (ntpStarted) return;
  configTime(0, 0, "pool.ntp.org", "time.cloudflare.com", "time.google.com");
  ntpStarted = true;
}

// ================================================================ Wi-Fi ===
int wifiRssi() {
  int r = WiFi.RSSI();
  if (r < 0 && r > -127) lastGoodRssi = r;      // the driver sometimes reports nonsense like +2
  return lastGoodRssi;
}

bool wifiConnect() {
  if (!cfg.ssid.length()) return false;
  WiFi.mode(WIFI_STA);
  WiFi.setHostname(HOSTNAME);
#if ENABLE_IPV6
  WiFi.enableIPv6(true);
#endif
  IPAddress ip, gw, mask;
  bool useStatic = cfg.ip.length() && ip.fromString(cfg.ip) && gw.fromString(cfg.gw) && mask.fromString(cfg.mask);
  if (useStatic) WiFi.config(ip, gw, mask, IPAddress(UPSTREAM_DNS_1), IPAddress(UPSTREAM_DNS_2));

  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(cfg.ssid.c_str(), cfg.pass.c_str());
  Serial.printf("[wifi] connecting to \"%s\"", cfg.ssid.c_str());
  uint32_t t0 = millis();
  while (!WiFi.isConnected() && millis() - t0 < WIFI_CONNECT_TIMEOUT_S * 1000UL) {
    ledTick(); delay(100);
    if ((millis() - t0) % 1000 < 100) Serial.print(".");
  }
  Serial.println();
  if (!WiFi.isConnected()) { Serial.println("[wifi] could not connect"); return false; }

  // First time with a fixed IP: learn gateway + mask from DHCP, then restart
  if (cfg.ip.length() && !useStatic) {
    cfg.gw = WiFi.gatewayIP().toString();
    cfg.mask = WiFi.subnetMask().toString();
    saveSettings();
    Serial.printf("[wifi] learned gateway %s, restarting with fixed IP %s\n", cfg.gw.c_str(), cfg.ip.c_str());
    delay(300);
    ESP.restart();
  }
  Serial.printf("[wifi] connected, IP %s, signal %d dBm\n", WiFi.localIP().toString().c_str(), wifiRssi());
  if (MDNS.begin(HOSTNAME)) MDNS.addService("http", "tcp", 80);
  startNtp();
  return true;
}

void wifiStartSetup() {
  setupMode = true;
  Serial.println("[setup] starting setup network " SETUP_AP_SSID);
  WiFi.disconnect(true);
  WiFi.mode(WIFI_AP_STA);
  scanNetworks();
  WiFi.softAP(SETUP_AP_SSID, SETUP_AP_PASS);
  delay(200);
  captiveDns.start(53, "*", WiFi.softAPIP());
  webStartPortal();
  Serial.printf("[setup] join Wi-Fi \"%s\" (password %s), then open http://%s\n",
                SETUP_AP_SSID, SETUP_AP_PASS, WiFi.softAPIP().toString().c_str());
}

void wifiTick() {
  if (setupMode) { captiveDns.processNextRequest(); return; }
  uint32_t now = millis();
  if (!WiFi.isConnected()) {
    if (wifiLostAt == 0) wifiLostAt = now;
    else if (now - wifiLostAt > 15000) { WiFi.reconnect(); wifiLostAt = now; }
  } else {
    wifiLostAt = 0;
    wifiRssi();
  }
}

// ============================================================== RGB LED ===
static uint32_t lastRgb = 0xFFFFFFFF;
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
  #define RGB_WRITE(pin, r, g, b) rgbLedWrite(pin, r, g, b)
#else
  #define RGB_WRITE(pin, r, g, b) neopixelWrite(pin, r, g, b)
#endif

static void setRgb(uint8_t r, uint8_t g, uint8_t b) {
#if USE_RGB_LED
  uint32_t c = ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
  if (c == lastRgb) return;            // only talk to the LED when it changes
  lastRgb = c;
  RGB_WRITE(PIN_RGB_LED, r, g, b);
#else
  (void)r; (void)g; (void)b;
#endif
}

static uint8_t sc(uint8_t v) { return (uint16_t)v * LED_BRIGHTNESS / 255; }

static bool     btnStable = HIGH, btnRaw = HIGH, btnLongDone = false;
static uint32_t btnChangedAt = 0, btnDownAt = 0;

void ledTick() {
  uint32_t now = millis();
  bool fast = (now / 250) % 2, slow = (now / 800) % 2;
  if (btnStable == LOW && now - btnDownAt > 1500) { fast ? setRgb(sc(255), sc(255), sc(255)) : setRgb(0, 0, 0); return; }
  if (setupMode)               { slow ? setRgb(0, sc(255), sc(255)) : setRgb(0, 0, 0); return; }
  if (!WiFi.isConnected())     { fast ? setRgb(0, 0, sc(255)) : setRgb(0, 0, 0); return; }
  if ((int32_t)(blockLedUntil - now) > 0) { setRgb(sc(255), 0, 0); return; }
  if (dlBusy)                  { slow ? setRgb(sc(200), sc(200), sc(200)) : setRgb(0, 0, 0); return; }
  if (listCount() == 0)        { fast ? setRgb(sc(200), 0, sc(255)) : setRgb(0, 0, 0); return; }
  if (paused)                  { setRgb(sc(255), sc(110), 0); return; }
  setRgb(0, sc(255), 0);
}

// ========================================================== BOOT button ===
void buttonTick() {
  bool r = digitalRead(PIN_BUTTON);
  uint32_t now = millis();
  if (r != btnRaw) { btnRaw = r; btnChangedAt = now; }
  if (now - btnChangedAt > 40 && r != btnStable) {
    btnStable = r;
    if (btnStable == LOW) { btnDownAt = now; btnLongDone = false; }
    else if (!btnLongDone && now - btnDownAt < 1500 && !setupMode) {
      paused = !paused;
      Serial.printf("[btn] blocking %s\n", paused ? "paused" : "resumed");
    }
  }
  if (btnStable == LOW && !btnLongDone && now - btnDownAt > FORGET_WIFI_HOLD_MS) {
    btnLongDone = true;
    Serial.println("[btn] forgetting Wi-Fi, restarting in setup mode");
    forgetWifi();
    saveLifetime();
    historySave();
    setRgb(0, sc(255), sc(255));
    delay(800);
    ESP.restart();
  }
}
