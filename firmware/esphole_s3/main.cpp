// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// main.cpp : setup() and loop(). See esphole.h for the module map.
#include "esphole.h"

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.printf("\nEspHOLE %s starting\n", FW_VERSION);
  Serial.printf("[hw] PSRAM %s (%u KB free), flash %u MB\n", psramFound() ? "found" : "NOT found",
                (unsigned)(ESP.getFreePsram() / 1024), (unsigned)(ESP.getFlashChipSize() >> 20));
  if (!psramFound()) Serial.println("[hw] tip: Tools > PSRAM > QSPI PSRAM");

  lockInit();
  pinMode(PIN_BUTTON, INPUT_PULLUP);
  if (!LittleFS.begin(true)) Serial.println("[fs] LittleFS mount failed (check Partition Scheme)");
  listInit();                         // reserve the PSRAM list area first (before fragmentation), load the list
  loadSettings();
  loadLifetime();
  userListsLoad();
  namesLoad();
  statsInit();

  if (!wifiConnect()) { wifiStartSetup(); return; }
  dnsStart();
  webStartNormal();
  Serial.printf("[web] dashboard: http://%s.local or http://%s\n", HOSTNAME, WiFi.localIP().toString().c_str());
}

void loop() {
  if (setupMode) {
    wifiTick();
    webTick();
    buttonTick();
    ledTick();
    delay(2);
    return;
  }
  webTick();
  wifiTick();
  listTick();
  buttonTick();
  ledTick();

  static bool restored = false;
  static uint32_t lastHist = 0, lastLife = 0;
  uint32_t now = millis();
  if (!restored && timeSynced()) { restored = true; historyRestore(); lastHist = now; }
  if (restored && now - lastHist > 10UL * 60UL * 1000UL) { lastHist = now; historySave(); }
  if (now - lastLife > 30UL * 60UL * 1000UL) { lastLife = now; saveLifetime(); }
  delay(2);
}
