// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  EspHOLE S3 (zero-solder) : settings
//
//  You do NOT need to edit this file. Wi-Fi, static IP and the admin
//  password are entered from your phone on the "EspHOLE-Setup" Wi-Fi page
//  the first time the board starts, and are saved inside the ESP32.
//  The values below are only defaults.
// ============================================================================
#pragma once

// ------------------------------------------------------------ Setup Wi-Fi ----
// Network the board creates when it has no Wi-Fi saved (or cannot connect).
#define SETUP_AP_SSID     "EspHOLE-Setup"
#define SETUP_AP_PASS     "esphole123"       // at least 8 characters
#define HOSTNAME          "esphole"          // dashboard at http://esphole.local

// Optional: pre-fill your Wi-Fi here to skip the phone setup. Leave "" to use
// the setup page (recommended).
#define DEFAULT_WIFI_SSID ""
#define DEFAULT_WIFI_PASS ""

// Seconds to try the saved Wi-Fi before opening the setup network.
#define WIFI_CONNECT_TIMEOUT_S  30

// ---------------------------------------------------------- Dashboard login ----
#define WEB_USER          "admin"
#define DEFAULT_WEB_PASS  "esphole"          // change it on the setup page

// -------------------------------------------------------------- Upstream DNS ----
// Lookups that are NOT blocked go here. After 3 timeouts in a row EspHOLE
// switches to the second one.
#define UPSTREAM_DNS_1    1, 1, 1, 1         // Cloudflare
#define UPSTREAM_DNS_2    9, 9, 9, 9         // Quad9

// ------------------------------------------------------------------ Blocking ----
#define BLOCK_SUBDOMAINS  1    // blocking ads.example.com also blocks x.ads.example.com
#define BLOCK_TTL         300  // seconds, TTL of the 0.0.0.0 answers

// Blocklists the board downloads by itself (no PC needed). They are merged.
// Any hosts file, plain domain list or adblock "||domain^" list works.
// Total limit: about 350,000 domains (what fits in the 1.5 MB flash copy).
static const char* const BLOCKLIST_SOURCES[] = {
  // HaGeZi Multi PRO: ads, trackers, telemetry, scams (~240,000, updated daily)
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
  // YouTube ad servers, kboghdady (~16,000)
  "https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/master/youtubelist.txt",
  // Smart TV ads and tracking, Perflyst (~500)
  "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt",

  // Optional extras: remove the // in front of a line to add it.
  // "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",             // ~82,000, mostly inside HaGeZi already
  // "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Extension/GoodbyeAds-YouTube-AdBlock.txt", // ~97,000 YouTube servers
};

// Download the lists again every N hours (0 = never, only the dashboard button).
// The dashboard can also switch the weekly update ON / OFF without reflashing.
// Uploading your own blocklist.bin switches it OFF so your list is kept.
#define BLOCKLIST_AUTO_UPDATE_HOURS  168      // once a week

// Domains that are never blocked (they and all their subdomains).
static const char* const ALLOWLIST[] = {
  "esphole.local",
  "whatsapp.net",
  "login.microsoftonline.com",
  "s.youtube.com",            // YouTube watch history
};

// --------------------------------------------------------- Onboard hardware ----
// Nothing is wired to the header pins. These parts are already on the board.
#define PIN_RGB_LED       48     // onboard WS2812 "RGB" LED
#define PIN_BUTTON        0      // onboard BOOT button
#define LED_BRIGHTNESS    12     // 0..255. The LED is very bright, keep it low
#define USE_RGB_LED       1      // 0 = LED always off
#define FORGET_WIFI_HOLD_MS 5000 // hold BOOT this long to forget Wi-Fi
