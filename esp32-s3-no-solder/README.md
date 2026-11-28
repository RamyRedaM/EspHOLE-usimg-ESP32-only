# EspHOLE S3: zero-solder edition

A Pi-hole style DNS ad blocker on a **YD-ESP32-S3** board (ESP32-S3-WROOM-1 **N8R2**: 8 MB flash, 2 MB PSRAM).
It needs no soldering and no extra parts: just the board, a USB-C cable and a 5 V charger.

This is a second way to build EspHOLE. The DNS engine, web dashboard and blocklist format are the same as the [main build](../README.md). Only the hardware side changes: the onboard RGB LED and BOOT button replace the OLED, LEDs and push button.

![wiring](ESPHole_S3_schematic.png)

## Parts

| Part | Qty |
|---|---|
| YD-ESP32-S3 N8R2 board (or any ESP32-S3-DevKitC-1 clone with PSRAM) | 1 |
| USB-C data cable | 1 |
| 5 V USB charger, 1 A or more | 1 |

The board's own parts handle the user interface:

| Onboard part | GPIO | Use |
|---|---|---|
| RGB LED (WS2812) | 48 | Status colours (see below) |
| BOOT button | 0 | Short press = pause / resume blocking |

## RGB LED

| Colour | Meaning |
|---|---|
| Blinking blue | Joining Wi-Fi |
| Green | Blocking active |
| Red flash | A query was just blocked |
| Amber | Blocking paused |
| Blinking purple | No blocklist loaded yet |

If the LED never lights up, your board version may need its tiny "RGB" pad bridged. Everything else still works without it, and you can set `USE_RGB_LED 0`.

## Arduino IDE settings

| Setting | Value |
|---|---|
| Board | **ESP32S3 Dev Module** |
| Flash Size | **8MB (64Mb)** |
| PSRAM | **QSPI PSRAM** |
| Partition Scheme | **8M with spiffs (3MB APP/1.5MB SPIFFS)** |
| USB CDC On Boot | Disabled (when uploading through the COM port) |
| Upload Speed | 921600 |

No extra libraries are needed.

## Steps

1. Edit `esphole_s3/config.h`: Wi-Fi name and password, static IP, and `WEB_PASS`.
2. Plug the board's **COM** USB-C port (the one beside the CH343P chip) into your PC. If no COM port appears, install the **CH343** driver from WCH.
3. Open `esphole_s3/esphole_s3.ino` and click **Upload**. If it hangs on `Connecting....`, hold **BOOT**, tap **RST**, then release BOOT.
4. Open the Serial Monitor at 115200 and check for `PSRAM found` and `[dns] ready on port 53`.
5. On your PC, run `python3 gen_blocklist.py` from the repo root to build `data/blocklist.bin`. See [Build and upload the blocklist](../README.md#7-build-and-upload-the-blocklist) for options.
6. Open `http://esphole.local` (or the static IP), choose **Upload blocklist.bin** and log in. The LED turns from purple to green.
7. Move the board to the USB charger.
8. In your router, set the DHCP **DNS server** to the ESPHole IP (default `192.168.1.53`). Reconnect your devices.

## Capacity

The 2 MB PSRAM holds about 450,000 domains, and the 1.5 MB file system about 390,000. The default StevenBlack list (about 80,000 to 160,000 domains) fits easily and runs fully from PSRAM.

## Files in this folder

| File | Purpose |
|---|---|
| `esphole_s3/esphole_s3.ino` | Firmware for the ESP32-S3 (onboard RGB LED and BOOT button) |
| `esphole_s3/config.h` | User settings (Wi-Fi, IP, DNS, allowlist, password, LED) |
| `ESPHole_S3_schematic.png` / `.svg` | Zero-solder wiring diagram |

The blocklist builder is the shared `gen_blocklist.py` in the repo root.
