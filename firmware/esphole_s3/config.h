// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
// ============================================================================
//  EspHOLE S3 (zero-solder) : settings
//
//  You do NOT need to edit this file. Wi-Fi, fixed IP, dashboard password,
//  your own allow / block lists and device names are all set from the phone
//  or the dashboard and saved inside the ESP32. The values below are defaults.
// ============================================================================
#pragma once

// ------------------------------------------------------------ Setup Wi-Fi ----
#define SETUP_AP_SSID     "EspHOLE-Setup"    // network the board opens when it has no Wi-Fi
#define SETUP_AP_PASS     "esphole123"       // at least 8 characters
#define HOSTNAME          "esphole"          // dashboard at http://esphole.local
#define DEFAULT_WIFI_SSID ""                 // optional: pre-fill to skip the phone setup
#define DEFAULT_WIFI_PASS ""
#define WIFI_CONNECT_TIMEOUT_S  30           // then open the setup network
#define ENABLE_IPV6       1                  // also answer DNS over IPv6

// ---------------------------------------------------------- Dashboard login ----
#define WEB_USER          "admin"
#define DEFAULT_WEB_PASS  "esphole"          // change it on the setup page
#define PUBLIC_DASHBOARD  0                  // 1 = anyone on the Wi-Fi may VIEW the dashboard
                                             //     (buttons always need the password)

// -------------------------------------------------------------- Upstream DNS ----
#define UPSTREAM_DNS_1    1, 1, 1, 1         // Cloudflare
#define UPSTREAM_DNS_2    9, 9, 9, 9         // Quad9 (used if Cloudflare stops answering)
#define LAN_ONLY          1                  // answer only devices on your home network

// ---------------------------------------------------------------- DNS cache ----
#define CACHE_SLOTS       2048               // answers remembered (power of two)
#define CACHE_RING_KB     160                // memory for the answers (PSRAM)
#define CACHE_MAX_TTL     3600               // keep an answer at most 1 hour
#define CACHE_NEG_TTL     120                // "does not exist" answers: 2 minutes

// ------------------------------------------------------------------ Blocking ----
#define BLOCK_SUBDOMAINS  1    // blocking ads.example.com also blocks x.ads.example.com
#define BLOCK_TTL         300  // seconds, TTL of the 0.0.0.0 answers
#define LIST_CAP          340000   // max domains (PSRAM area 1.42 MB, flash copy 1.36 MB)

// Blocklists the board downloads by itself (no PC needed). They are merged.
// Any hosts file, plain domain list or adblock "||domain^" list works.
static const char* const BLOCKLIST_SOURCES[] = {
  // HaGeZi Multi PRO: ads, trackers, telemetry, scams (~240,000, updated daily)
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
  // StevenBlack unified hosts (~80,000, adds ~70,000 not in HaGeZi)
  "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
  // YouTube ad servers, kboghdady (~16,000)
  "https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/master/youtubelist.txt",
  // Smart TV ads and tracking, Perflyst (~500)
  "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt",
  // Encrypted-DNS (DoH) servers, HaGeZi (~3,600): stops apps and browsers
  // from going around EspHOLE with their own DNS
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt",

  // Optional extra: remove the // to add it (total must stay under LIST_CAP)
  // "https://raw.githubusercontent.com/jerryn70/GoodbyeAds/master/Extension/GoodbyeAds-YouTube-AdBlock.txt",
};

// Automatic list update: every N hours, at UPDATE_HOUR local time (time comes
// from the internet; your time zone is taken from the dashboard browser).
// The dashboard button switches it ON / OFF without reflashing.
#define BLOCKLIST_AUTO_UPDATE_HOURS  168      // once a week (0 = never)
#define UPDATE_HOUR                  4        // 4 AM

// Domains that are never blocked (they and all their subdomains). You can
// add more from the dashboard ("Allow") without reflashing.
static const char* const ALLOWLIST[] = {
  "esphole.local",
  "whatsapp.net",
  "login.microsoftonline.com",
  "s.youtube.com",            // YouTube watch history
};

// --------------------------------------------------------- Onboard hardware ----
#define PIN_RGB_LED       48     // onboard WS2812 "RGB" LED
#define PIN_BUTTON        0      // onboard BOOT button
#define LED_BRIGHTNESS    12     // 0..255. The LED is very bright, keep it low
#define USE_RGB_LED       1      // 0 = LED always off
#define FORGET_WIFI_HOLD_MS 5000 // hold BOOT this long to forget Wi-Fi
