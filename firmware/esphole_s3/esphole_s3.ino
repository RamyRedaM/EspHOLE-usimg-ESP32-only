// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  EspHOLE S3 : zero-solder network-wide DNS ad blocker (Pi-hole style)
//
//  Hardware : ESP32-S3 dev board with ESP32-S3-WROOM-1 N8R2
//             (8 MB flash, 2 MB PSRAM). One USB-C cable, nothing else.
//  Core     : Arduino-ESP32 3.x or 4.x (board "ESP32S3 Dev Module")
//  Libraries: none beyond the ESP32 core
//
//  What it does
//  * First start: opens Wi-Fi "EspHOLE-Setup". Join it from your phone,
//    pick your home Wi-Fi, type the password, choose a fixed IP. Saved in flash.
//  * Answers DNS on UDP port 53. Blocked names get 0.0.0.0 / ::, the rest
//    is forwarded to Cloudflare (Quad9 as backup) and relayed back.
//  * Downloads its own blocklist from the internet (HaGeZi PRO + YouTube + SmartTV by
//    default), keeps it in PSRAM and saves a copy in flash.
//  * Web dashboard at http://esphole.local : stats, pause, update list,
//    test a domain, Wi-Fi settings, upload your own blocklist.bin.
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
//
//  This file is intentionally short. All the code is in the "esphole.cpp"
//  tab and the settings are in the "config.h" tab. Arduino IDE builds all
//  three together: just press Upload.
// ============================================================================
