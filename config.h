// ============================================================================
//  ESPHole for ESP32 : user configuration
//  Edit this file, then build and flash esphole.ino
// ============================================================================
#pragma once

// ---------------------------------------------------------------- Wi-Fi ----
#define WIFI_SSID        "YourWiFiName"
#define WIFI_PASS        "YourWiFiPassword"
#define HOSTNAME         "esphole"          // web UI at http://esphole.local

// A fixed IP is strongly recommended, because your router / devices will
// point their DNS at this address. Set USE_STATIC_IP to 0 to use DHCP
// (then reserve the address in your router instead).
#define USE_STATIC_IP    1
#define STATIC_IP        192, 168, 1, 53
#define GATEWAY_IP       192, 168, 1, 1
#define SUBNET_MASK      255, 255, 255, 0

// ------------------------------------------------------------- Upstream ----
// Queries that are NOT blocked are forwarded here. If the primary stops
// answering (3 timeouts in a row) ESPHole switches to the secondary.
#define UPSTREAM_DNS_1   1, 1, 1, 1         // Cloudflare
#define UPSTREAM_DNS_2   9, 9, 9, 9         // Quad9

// ------------------------------------------------------------- Blocking ----
// 1 = blocking "ads.example.com" also blocks "x.ads.example.com"
#define BLOCK_SUBDOMAINS 1
// TTL (seconds) sent with blocked answers
#define BLOCK_TTL        300

// Domains that are never blocked (they and all their subdomains).
// Keep at least one entry in the list.
static const char* const ALLOWLIST[] = {
  "esphole.local",
  "whatsapp.net",
  "login.microsoftonline.com",
  "s.youtube.com",            // YouTube watch history
};

// ------------------------------------------------------------ Web admin ----
// Username / password for the actions on the web page (pause, upload list).
#define WEB_USER         "admin"
#define WEB_PASS         "change-me"

// ------------------------------------------------------------- Hardware ----
#define USE_OLED         1      // 0.96" SSD1306 128x64 I2C display, 0 = none
#define OLED_I2C_ADDR    0x3C   // some modules use 0x3D
#define PIN_SDA          21
#define PIN_SCL          22
#define PIN_LED_BLOCK    25     // green: flashes on every blocked query
#define PIN_LED_WIFI     26     // blue: solid = Wi-Fi up, blinking = connecting
#define PIN_BUTTON       27     // push button to GND: toggles pause
