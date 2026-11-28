// ============================================================================
//  ESPHole S3 : user configuration
//  Board: YD-ESP32-S3 / ESP32-S3-DevKitC-1 clone, module ESP32-S3-WROOM-1 N8R2
//  Zero-solder build: USB power only, onboard RGB LED + onboard BOOT button.
//  Edit this file, then build and flash esphole_s3.ino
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

// ------------------------------------------------- Onboard hardware only ----
// Nothing is wired to the header pins. Both parts below are already on the board.
#define PIN_RGB_LED      48     // onboard WS2812 RGB LED (marked "RGB")
#define PIN_BUTTON       0      // onboard BOOT button: short press = pause/resume
#define RGB_BRIGHTNESS   12     // 0..255, the LED is very bright, keep it low
#define USE_RGB_LED      1      // 0 = keep the LED off (e.g. in a bedroom)
