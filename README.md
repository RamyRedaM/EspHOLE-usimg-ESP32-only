# EspHOLE using ESP32 only

**A network-wide ad blocker on a $5 ESP32 board.** EspHOLE is a small DNS server, in the same spirit as Pi-hole. Every device on your Wi-Fi asks it to look up website names. It answers known ad and tracker domains with `0.0.0.0`, so those ads never load. Every other lookup goes to a normal DNS server (Cloudflare, with Quad9 as backup).

![EspHOLE schematic](ESPHole_schematic.png)

> **Two ways to build it**
> - **Classic build** (this page): any ESP32 board, with an optional OLED, two LEDs and a push button on a breadboard.
> - **Zero-solder ESP32-S3 build**: a YD-ESP32-S3 N8R2 board on a USB charger, nothing wired to the pins. It uses the onboard RGB LED and BOOT button, and the 2 MB PSRAM holds bigger blocklists. See [`esp32-s3-no-solder/`](esp32-s3-no-solder/README.md).

---

## Contents

1. [How it works](#1-how-it-works)
2. [What you need](#2-what-you-need)
3. [Wiring](#3-wiring)
4. [Install the software](#4-install-the-software)
5. [Configure](#5-configure-confighh)
6. [Flash the firmware](#6-flash-the-firmware)
7. [Build and upload the blocklist](#7-build-and-upload-the-blocklist)
8. [Point your network at EspHOLE](#8-point-your-network-at-esphole)
9. [Using EspHOLE](#9-using-esphole)
10. [Troubleshooting](#10-troubleshooting)
11. [Capacity and limits](#11-capacity-and-limits)
12. [Project files](#12-project-files)

---

## 1. How it works

```
 Phone / laptop / TV
        |  "where is ads.tracker.com?"
        v
 +-------------------+   in blocklist?  YES -> answer 0.0.0.0 (ad blocked, LED flashes)
 |  EspHOLE (ESP32)  |
 |  UDP port 53      |   NO -> forward to 1.1.1.1 -> relay real answer back
 +-------------------+
```

- The blocklist is stored as compact 4-byte fingerprints (hashes) of each domain, so about 150,000 domains fit in 600 KB of flash.
- Blocking `ads.example.com` also blocks every subdomain such as `x.ads.example.com`.
- Domains on your allowlist are never blocked.
- A web dashboard shows live statistics and lets you pause blocking or upload a new list.

---

## 2. What you need

### Hardware (bill of materials)

| Ref | Part | Qty | Required? |
|---|---|---|---|
| U1 | ESP32 DevKit V1 (ESP32-WROOM-32, 4 MB flash) | 1 | **Yes** |
| J1 | Micro-USB cable + 5 V source (router USB port or phone charger, 1 A) | 1 | **Yes** |
| U2 | SSD1306 0.96" OLED, 128x64, I2C | 1 | Optional |
| LED1 | 5 mm LED, green ("ad blocked") | 1 | Optional |
| LED2 | 5 mm LED, blue ("Wi-Fi status") | 1 | Optional |
| R1, R2 | 330 Ω resistor, 1/4 W | 2 | With the LEDs |
| SW1 | 6x6 mm tactile push button ("pause") | 1 | Optional |
| C1 | 100 nF ceramic capacitor (button debounce) | 1 | Optional |
| - | Breadboard or perfboard, jumper wires | 1 | - |

> A bare ESP32 board on its own is a complete ad blocker. The OLED, LEDs and button only add status display and a physical pause switch.
>
> Boards with PSRAM (ESP32-WROVER, ESP32-S3) are faster and hold bigger lists. See [Capacity](#11-capacity-and-limits).

### Software

- [Arduino IDE 2.x](https://www.arduino.cc/en/software) (Windows, macOS or Linux)
- Python 3.8 or newer (to build the blocklist), from [python.org](https://www.python.org/downloads/)
- A USB driver for your board if your PC doesn't see it: **CP210x** (Silicon Labs) or **CH340** (WCH), depending on the USB chip printed on the board

---

## 3. Wiring

See the schematic at the top ([SVG version](ESPHole_schematic.svg) for zooming).

| Part | Part pin | Connects to ESP32 |
|---|---|---|
| OLED U2 | VCC | **3V3** |
| OLED U2 | GND | **GND** |
| OLED U2 | SCL | **GPIO22** (D22) |
| OLED U2 | SDA | **GPIO21** (D21) |
| LED1 green | anode (long leg) via R1 330 Ω | **GPIO25** (D25) |
| LED1 green | cathode (short leg, flat side) | **GND** |
| LED2 blue | anode (long leg) via R2 330 Ω | **GPIO26** (D26) |
| LED2 blue | cathode (short leg, flat side) | **GND** |
| SW1 button | leg 1 | **GPIO27** (D27) |
| SW1 button | leg 2 | **GND** |
| C1 100 nF (optional) | across SW1 | GPIO27 to GND |

Notes:
- Power the OLED from **3V3**, not VIN (5 V).
- The button needs no external resistor, because the firmware turns on the ESP32's internal pull-up.
- Most OLED modules already have I2C pull-up resistors fitted.
- Don't move parts onto GPIO6 to GPIO11 (used by the flash chip), or onto the boot strap pins GPIO0, 2, 12 or 15.
- Some OLED modules print the pins in a different order (for example GND VCC SCL SDA or VCC GND SCL SDA). Wire them by **name**, not by position.

---

## 4. Install the software

### 4.1 Arduino IDE and ESP32 support

1. Install and open **Arduino IDE 2.x**.
2. Go to **File > Preferences** and paste this into *Additional boards manager URLs*:
   ```
   https://espressif.github.io/arduino-esp32/package_esp32_index.json
   ```
3. Go to **Tools > Board > Boards Manager**, search **esp32**, and install **"esp32 by Espressif Systems"** (version 2.x or 3.x both work).

### 4.2 Libraries (only if you use the OLED)

**Tools > Manage Libraries**, then install:
- **Adafruit SSD1306**
- **Adafruit GFX Library** (accept "Install all" if asked for dependencies)

`WiFi`, `WebServer`, `ESPmDNS` and `LittleFS` come with the ESP32 board package, so you don't install those.

### 4.3 Get the code

Click **Code > Download ZIP** on this page and unzip it, or run:
```bash
git clone https://github.com/RamyRedaM/esphole-usimg-esp32-only.git
```
Arduino needs the sketch to sit in a folder with the same name as the `.ino` file. Rename the folder to **`esphole`** so you end up with `esphole/esphole.ino`.

---

## 5. Configure (`config.h`)

Open `esphole.ino` in Arduino IDE. `config.h` opens as a second tab. Change these values:

| Setting | What to put | Example |
|---|---|---|
| `WIFI_SSID` / `WIFI_PASS` | Your Wi-Fi name and password (2.4 GHz network, the ESP32 has no 5 GHz) | `"HomeWiFi"` |
| `USE_STATIC_IP` | `1` = fixed IP (recommended), `0` = DHCP | `1` |
| `STATIC_IP` | A free address on your network, outside the router's DHCP range | `192, 168, 1, 53` |
| `GATEWAY_IP` | Your router's address | `192, 168, 1, 1` |
| `SUBNET_MASK` | Usually unchanged | `255, 255, 255, 0` |
| `UPSTREAM_DNS_1/2` | Where allowed lookups go | Cloudflare `1,1,1,1` / Quad9 `9,9,9,9` |
| `BLOCK_SUBDOMAINS` | `1` = blocking a domain also blocks its subdomains | `1` |
| `ALLOWLIST[]` | Domains that must never be blocked | `"whatsapp.net"` |
| `WEB_USER` / `WEB_PASS` | Login for dashboard actions. **Change the password.** | `admin` / your own |
| `USE_OLED` | `1` if the OLED is fitted, `0` if not | `1` |
| `OLED_I2C_ADDR` | `0x3C` for most modules, `0x3D` for some | `0x3C` |

> **Finding your router address:** on Windows run `ipconfig` and read *Default Gateway*. On macOS or Linux run `ip route` or `netstat -rn`. If your network is `192.168.0.x` or `10.0.0.x`, change `STATIC_IP` and `GATEWAY_IP` to match.
>
> **Keep your real Wi-Fi password out of GitHub.** Edit `config.h` locally and don't commit it back to a public repo.

---

## 6. Flash the firmware

1. Plug the ESP32 into your PC with a USB **data** cable. Some cables only carry power.
2. Set these under **Tools**:

   | Setting | Value |
   |---|---|
   | Board | **ESP32 Dev Module** (or your exact board) |
   | Port | the new COM / `/dev/ttyUSB*` / `/dev/cu.*` port |
   | Partition Scheme | **Default 4MB with spiffs (1.2MB APP / 1.5MB SPIFFS)** |
   | Upload Speed | 921600 (use 115200 if uploads fail) |
   | PSRAM | Enabled (only for WROVER / S3 boards with PSRAM) |

3. Click **Upload** (the right-arrow button). If it hangs at `Connecting....`, hold the board's **BOOT** button until the upload starts.
4. Open **Tools > Serial Monitor** at **115200 baud** and press the board's **EN/RST** button. You should see:
   ```
   ESPHole for ESP32 starting
   [list] no /blocklist.bin, nothing will be blocked
   [wifi] connected, IP 192.168.1.53
   [dns] ready on port 53
   ```
   The "no blocklist" line is expected at this point. You add the list in the next step.

---

## 7. Build and upload the blocklist

### 7.1 Build `blocklist.bin` on your PC

In a terminal, inside the project folder:
```bash
python3 gen_blocklist.py
```
(On Windows, use `py gen_blocklist.py` if `python3` isn't found.)

This downloads the well-known **StevenBlack unified hosts list**, removes duplicates and unneeded subdomains, and writes `data/blocklist.bin`. The output looks like this:
```
Wrote data/blocklist.bin: 1xxxxx domains, ~600 KB
```

**Options:**

| Command | Effect |
|---|---|
| `python3 gen_blocklist.py -s URL1 -s URL2` | Use your own lists (URLs or local files; hosts, plain-domain and `||domain^` adblock formats all work) |
| `python3 gen_blocklist.py --allow allow.txt` | Leave out domains listed in `allow.txt` (one per line) |
| `python3 gen_blocklist.py --max 100000` | Limit the size (default 150,000) |
| `python3 gen_blocklist.py --no-collapse` | Keep every subdomain entry (use with `BLOCK_SUBDOMAINS 0`) |

### 7.2 Upload it to EspHOLE

**Option A: web dashboard (easiest)**
1. Open **http://esphole.local** or **http://192.168.1.53** (your `STATIC_IP`) in a browser on the same Wi-Fi.
2. Under *Upload blocklist.bin*, choose `data/blocklist.bin` and click **Upload**.
3. Log in with `WEB_USER` / `WEB_PASS`.
4. After "Blocklist loaded.", the dashboard shows the domain count.

**Option B: Arduino LittleFS uploader**
1. Install the [arduino-littlefs-upload](https://github.com/earlephilhower/arduino-littlefs-upload) plugin (put the `.vsix` file in `~/.arduinoIDE/plugins/` and restart the IDE).
2. Make sure `blocklist.bin` is in the sketch's `data/` folder and close the Serial Monitor.
3. Press **Ctrl+Shift+P** (**Cmd+Shift+P** on macOS) and run **"Upload LittleFS to Pico/ESP8266/ESP32"**.

The list is stored in flash, so it survives reboots and power cuts. To refresh it, rebuild it and upload again (once a month is plenty).

---

## 8. Point your network at EspHOLE

Test on one device first, then switch the whole network over.

### 8.1 Test on a single device

| Device | Where to set DNS |
|---|---|
| **Windows 10/11** | Settings > Network & Internet > Wi-Fi > (your network) > DNS server assignment > Edit > Manual > IPv4 on > Preferred DNS = `192.168.1.53` |
| **macOS** | System Settings > Wi-Fi > Details > DNS > `+` > `192.168.1.53` (remove the other entries) |
| **iPhone / iPad** | Settings > Wi-Fi > (i) > Configure DNS > Manual > add `192.168.1.53`, delete the others |
| **Android** | Settings > Wi-Fi > (network) > Edit > Advanced > IP settings: Static > DNS 1 = `192.168.1.53` |

Check it's working: open a site with lots of ads, or run
```bash
nslookup doubleclick.net 192.168.1.53
```
The answer should be `0.0.0.0`, and the green LED flashes.

### 8.2 Whole network (recommended)

1. Log in to your router (usually `http://192.168.1.1`).
2. Find **LAN / DHCP server settings**.
3. Set **Primary DNS = `192.168.1.53`** (your EspHOLE IP).
4. **Leave Secondary DNS empty**, or set it to the same IP. If you add a public DNS as secondary, devices will skip EspHOLE and ads will come back.
5. Save, then reconnect your devices to Wi-Fi (or reboot them) so they pick up the new DNS.

> **Turn off "Secure DNS" / DNS-over-HTTPS** in browsers (Chrome: Settings > Privacy > Use secure DNS; Firefox: Settings > Privacy > DNS over HTTPS) and **Private DNS** on Android (set it to *Off* or *Automatic*). Encrypted DNS goes straight past EspHOLE.

**Power tip:** plug EspHOLE into the router's USB port so it powers on with the router.

---

## 9. Using EspHOLE

### 9.1 Web dashboard: `http://esphole.local`

| Element | What it does |
|---|---|
| **Queries / Blocked / Blocked %** | Live counts since the last boot (refresh every 2 s) |
| **Domains in list** | Size of the loaded list and where it lives: RAM, PSRAM or flash |
| **Forwarded / timeouts** | Lookups sent upstream, and how many got no reply |
| **Free heap / uptime** | Free memory and running time |
| **Pause / resume** | Turns blocking off or on (login required) |
| **Reload list** | Re-reads `blocklist.bin` from flash |
| **Test a domain** | Type a domain to see whether it's blocked or allowed |
| **Upload blocklist.bin** | Replaces the list (login required) |
| **Recently blocked** | The last 20 blocked domains, newest first |

If `esphole.local` doesn't open (common on some Android phones), use the IP address.

### 9.2 Hardware indicators

| Indicator | Meaning |
|---|---|
| **Green LED** flash | An ad or tracker lookup was just blocked |
| **Blue LED** solid | Connected to Wi-Fi |
| **Blue LED** blinking | Connecting or reconnecting to Wi-Fi |
| **OLED** | Status (ACTIVE / PAUSED), IP address, list size, total queries, and the "Nah" count of blocked lookups |
| **Button** press | Toggles pause / resume |

### 9.3 When a site or app breaks

1. On the dashboard, look at **Recently blocked** while you use the broken site.
2. Check the suspect domain with **Test a domain**.
3. Add it to `ALLOWLIST[]` in `config.h` and re-flash, **or** put it in `allow.txt` and rebuild the list with `--allow allow.txt`, then upload.
4. For a quick fix, press **Pause**, use the site, then resume.

### 9.4 HTTP API (for scripts or home automation)

| Method | URL | Auth | Returns |
|---|---|---|---|
| GET | `/api/stats` | no | JSON with all counters, list size, recent blocks, upstream |
| GET | `/api/check?d=example.com` | no | `{"blocked":true/false}` |
| POST | `/api/pause` | yes | Toggles pause, returns the new state |
| POST | `/api/reload` | yes | Reloads the list from flash |
| POST | `/upload` | yes | Multipart upload of `blocklist.bin` |

Example: `curl -u admin:yourpass -X POST http://192.168.1.53/api/pause`

---

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| PC doesn't see the board | Use a data USB cable and install the CP210x or CH340 driver |
| Upload stuck at `Connecting...` | Hold **BOOT** during upload, or lower Upload Speed to 115200 |
| `[wifi] not connected` | Check SSID and password, use a 2.4 GHz network, move closer to the router |
| Can't reach the dashboard | Check the IP in Serial Monitor. Make sure `STATIC_IP` is in your network range and not used by another device |
| OLED blank, `[oled] not found` | Check SDA=21 and SCL=22, power from 3V3, try `OLED_I2C_ADDR 0x3D` |
| Ads still showing | Remove the secondary DNS in the router, turn off browser Secure DNS / Android Private DNS, reconnect the device |
| Upload fails, "not a valid blocklist.bin" | Rebuild with `gen_blocklist.py`. Check the partition scheme gives at least 1 MB of storage |
| List shows "flash" mode | Normal on boards without PSRAM. Lookups still work, just a little slower |
| Some sites slow | Many timeouts: check upstream DNS reachability, or raise `PENDING_TIMEOUT_MS` |
| Internet down if EspHOLE is unplugged | Expected when it's the only DNS. Set the router's DNS back to automatic, or keep EspHOLE powered from the router |

---

## 11. Capacity and limits

| Board | Where the list lives | Practical size |
|---|---|---|
| ESP32-WROOM-32 (no PSRAM) | Small lists in RAM, larger lists searched in flash | up to about 150,000 domains |
| ESP32-WROVER / ESP32-S3 with PSRAM | PSRAM (fastest) | 300,000+ (raise `--max`, choose a partition with more storage) |

- Handles plain DNS over UDP port 53 (IPv4 clients). Blocked `A` lookups get `0.0.0.0` and `AAAA` lookups get `::`.
- Up to 64 lookups can wait on the upstream server at once. That's plenty for a home network of 20 to 40 devices.
- Statistics reset at reboot.
- Encrypted DNS (DoH / DoT) from devices is not filtered (see section 8).
- On rare occasions two different domains share the same 32-bit fingerprint, so a legitimate domain could be blocked by mistake. If that happens, add it to the allowlist.

---

## 12. Project files

| File | Purpose |
|---|---|
| `esphole.ino` | Firmware: DNS engine, web dashboard, OLED, LEDs, button |
| `config.h` | All user settings (Wi-Fi, IP, DNS, allowlist, pins, password) |
| `gen_blocklist.py` | Builds `data/blocklist.bin` from public lists |
| `esp32-s3-no-solder/` | Zero-solder ESP32-S3 edition: firmware, config, wiring diagram, guide |
| `ESPHole_schematic.png` / `.svg` | Circuit schematic and parts list |
| `LICENSE` | MIT license |

### Blocklist file format
```
"EHB1" (4 bytes) | count (uint32, little-endian) | count x uint32 FNV-1a hashes, sorted
```
The domains are lower-cased and hashed with 32-bit FNV-1a. The firmware and the Python script use the same function.

---

## License

MIT, see [LICENSE](LICENSE). The blocklists you download are covered by their own licenses.
