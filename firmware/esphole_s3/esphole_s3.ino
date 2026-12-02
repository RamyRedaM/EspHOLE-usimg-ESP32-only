// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  EspHOLE S3 : zero-solder network-wide DNS ad blocker (Pi-hole style)
//
//  Hardware : ESP32-S3 dev board with ESP32-S3-WROOM-1 N8R2
//             (8 MB flash, 2 MB PSRAM). One USB-C cable, nothing else.
//  Core     : Arduino-ESP32 3.x or 4.x, board "ESP32S3 Dev Module",
//             Flash 8MB, PSRAM "QSPI PSRAM", Partition "8M with spiffs"
//  Libraries: none beyond the ESP32 core
//
//  This file is intentionally short. The firmware is split into modules
//  (see esphole.h for the map). Arduino IDE builds all tabs together:
//  just press Upload. Settings: config.h.
//
//  Onboard RGB LED (GPIO48)
//    cyan, slow blink : setup mode, join Wi-Fi "EspHOLE-Setup"
//    blue blinking    : connecting to your Wi-Fi
//    white blinking   : downloading the blocklist
//    purple blinking  : no blocklist yet
//    green            : running, blocking
//    amber            : paused
//    red flash        : an ad / tracker was just blocked
//
//  Onboard BOOT button (GPIO0)
//    short press      : pause / resume blocking
//    hold 5 seconds   : forget Wi-Fi and restart in setup mode
// ============================================================================
