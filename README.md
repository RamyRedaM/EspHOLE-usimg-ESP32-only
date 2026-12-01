# EspHOLE S3: zero-solder network ad blocker

**A Pi-hole style ad and tracker blocker on an ESP32-S3 board. All you need is the board and one USB-C cable. No soldering, no breadboard, no wires.**

EspHOLE is a small DNS server. Every phone, PC and TV in your home asks it for the address of every website. Ad and tracker names get the answer `0.0.0.0`, so they never load. Every other name is passed to Cloudflare (1.1.1.1), with Quad9 (9.9.9.9) as backup.

## The real thing: zero soldering, just the ESP32

![EspHOLE running on a real ESP32-S3 board, with its live dashboard](docs/real_build.jpg)

*A real EspHOLE at work. On the right: the ESP32-S3 board hanging from its single USB-C cable, with the green status light on. No soldering, no wires, no extra parts. On the screen: the live dashboard, 5 minutes after start, with **255,181 ad and tracker domains** loaded and **28% of all lookups already blocked**.*

- **Hardware:** one ESP32-S3 board and one USB-C cable. That's all.
- **Blocks** ads, trackers, telemetry and Smart TV spying for every device in your home.
- **Dashboard:** tracks everything live. Queries, blocked %, a timeline chart, top blocked domains, top devices, a full query log and more.

---

### How it is connected

![EspHOLE S3 schematic](docs/EspHOLE_S3_schematic.png)

---

## Contents

1. [How it works](#1-how-it-works)
2. [What you need](#2-what-you-need)
3. [Check your board](#3-check-your-board)
4. [Files in this package](#4-files-in-this-package)
5. [Step 1: Install the USB driver](#5-step-1-install-the-usb-driver)
6. [Step 2: Flash the firmware](#6-step-2-flash-the-firmware)
7. [Step 3: Log in to your Wi-Fi from your phone](#7-step-3-log-in-to-your-wi-fi-from-your-phone)
8. [Step 4: The blocklist downloads by itself](#8-step-4-the-blocklist-downloads-by-itself)
9. [Step 5: Point your network at EspHOLE](#9-step-5-point-your-network-at-esphole)
10. [Step 6: Test it](#10-step-6-test-it)
11. [Daily use: LED, button and dashboard](#11-daily-use-led-button-and-dashboard)
12. [Changing settings later](#12-changing-settings-later)
13. [Troubleshooting](#13-troubleshooting)
14. [Capacity, limits and security](#14-capacity-limits-and-security)
15. [How this release was tested](#15-how-this-release-was-tested)

---

## 1. How it works

```
 phone / PC / TV  --"where is ads.example.com?"-->  EspHOLE (ESP32-S3)
                                                     |  in blocklist?  yes -> answers 0.0.0.0 (ad never loads)
                                                     |                 no  -> asks 1.1.1.1, passes the answer back
```

- The blocklist (about **256,000 ad, tracker, YouTube-ad and Smart TV domains**, from three GitHub lists) is **downloaded by the ESP32 itself**. It is stored as 4-byte hashes in the 2 MB PSRAM, so every lookup takes microseconds.
- A copy is saved in flash, so it survives power cuts. The list refreshes itself once a week.
- Blocking `ads.example.com` also blocks `x.ads.example.com`.
- Wi-Fi is set up from your phone. You don't need to edit any code.

---

## 2. What you need

### Hardware

| Item | Notes |
|---|---|
| ESP32-S3 dev board with **ESP32-S3-WROOM-1 N8R2** | 8 MB flash, 2 MB PSRAM. Sold as "YD-ESP32-S3" or "ESP32-S3-DevKitC-1 N8R2", with two USB-C ports. |
| USB-C **data** cable | Some cables only charge. If your PC doesn't see the board, try another cable. |
| 5 V USB charger, 1 A or more | Any phone charger, or a USB port on your router or TV. Used after setup. |
| A phone | To choose your Wi-Fi during setup. |
| A home Wi-Fi network on **2.4 GHz** | The ESP32 cannot see 5 GHz-only networks. Most routers broadcast both. |

### Your board

<img src="docs/board_photo.jpg" alt="YD-ESP32-S3 N8R2 board used for EspHOLE" width="300" align="right">

The board used to build and test this project: **YD-ESP32-S3** with the **ESP32-S3-WROOM-1 N8R2** module.

| Part on the board (photo, top to bottom) | Use in EspHOLE |
|---|---|
| **Left USB-C** (next to the small square CH343P chip) | **COM** port: flashing, serial log and power |
| **Right USB-C** | Native USB: power only |
| **White square LED** marked "RGB" | Status light (cyan, blue, green, red...) |
| **Three tiny LEDs** left of "RGB" | Power (red, always on) and serial TX / RX |
| **BOOT** button | Short press = pause, hold 5 s = forget Wi-Fi |
| **RST** button | Restart |
| **Metal module** marked N8R2 | The ESP32-S3: 8 MB flash, 2 MB PSRAM, Wi-Fi antenna at the bottom edge |
| Header pins on both sides | **Not used.** Nothing to wire. |

> The **red LED that is always on is the power LED**, not an error. The status light is the white square RGB LED. If that one never lights, the board still works: some versions need the tiny "RGB" pad bridged before the LED works.

<br clear="right">

### PC software

You only need **one** of the two flashing paths: A or B.

| Software | Needed for | Where to get it | Cost |
|---|---|---|---|
| **Google Chrome** or **Microsoft Edge** (version 89+) | Path A: flash from the browser | Already on most PCs | Free |
| **WCH CH343 driver** | Windows only, if no COM port appears | <http://www.wch-ic.com/downloads/CH343SER_ZIP.html> | Free |
| Arduino IDE 2.x | Path B only (build from source or change `config.h`) | <https://www.arduino.cc/en/software> | Free |
| "esp32 by Espressif Systems" boards package (3.x or 4.x) | Path B only. Installed from inside Arduino IDE. | Boards Manager URL below | Free |
| Python 3 | Optional: only for a custom blocklist built on your PC | <https://www.python.org/downloads/> | Free |

macOS and Linux include the USB driver already.

---

## 3. Check your board

When you connect in Step 2, the flasher prints the chip details. A board that matches this guide shows:

```
Chip is ESP32-S3 (QFN56) (revision v0.2)
Features: Wi-Fi, BT 5 (LE), Dual Core + LP Core, 240MHz, Embedded PSRAM 2MB (AP_3v3)
Crystal is 40MHz
Detected flash size: 8MB
```

What these lines mean:

- **Embedded PSRAM 2MB**: the PSRAM is inside the chip package and wired as *Quad SPI*. In Arduino IDE that's **PSRAM: QSPI PSRAM**, not OPI. The wrong setting stops PSRAM from being detected.
- **Detected flash size 8MB**: use **Flash Size: 8MB** and the **8M with spiffs** partition scheme.
- If your board shows *Embedded PSRAM 8MB* (N16R8 or N8R8 boards), it still works. In Path B, choose **OPI PSRAM** instead.

---

## 4. Files in this package

| File | What it is | Used with | When |
|---|---|---|---|
| `firmware/bin/EspHOLE_S3_full_0x0.bin` | Complete firmware, one file | **Web flasher** (Path A) or esptool, at address **0x0** | Step 2, Path A |
| `firmware/bin/bootloader_0x0.bin` | Bootloader | esptool / Flash Download Tool, at **0x0** | Only if you flash the 4 parts separately |
| `firmware/bin/partitions_0x8000.bin` | Partition table | same, at **0x8000** | same |
| `firmware/bin/boot_app0_0xe000.bin` | OTA selector | same, at **0xe000** | same |
| `firmware/bin/esphole_app_0x10000.bin` | The EspHOLE program | same, at **0x10000** | same |
| `firmware/bin/SHA256SUMS.txt` | Checksums of the files above | Any SHA-256 tool | Optional check |
| `firmware/esphole_s3/esphole_s3.ino` | Sketch to open in Arduino IDE | **Arduino IDE** (Path B) | Step 2, Path B |
| `firmware/esphole_s3/esphole.cpp` | All the firmware code (opens as a tab) | Arduino IDE | Path B |
| `firmware/esphole_s3/config.h` | Defaults: blocklist sources, allowlist, upstream DNS, LED brightness | Arduino IDE | Only to change defaults |
| `tools/gen_blocklist.py` | Builds a custom `blocklist.bin` on your PC | **Python 3** | Optional |
| `docs/EspHOLE_S3_schematic.png` / `.svg` | Circuit schematic and connection diagram | Any image viewer / browser | Reference |
| `docs/make_schematic.py` | Script that draws the schematic | Python 3 | Only to edit the drawing |

---

## 5. Step 1: Install the USB driver

Your board has two USB-C ports:

| Port | Where | Use it for |
|---|---|---|
| **COM** | next to the small square **CH343P** chip | **Flashing and the serial log.** Use this one. |
| **USB** | the other port | Power only (also native USB, not needed here) |

1. Plug the **COM** port into your PC.
2. **Windows:** open *Device Manager > Ports (COM & LPT)*. You should see **USB-Enhanced-SERIAL CH343 (COMx)**. Note the COM number.
   - If it shows a yellow warning icon, or nothing appears, download **CH343SER.ZIP** from the WCH link above. Extract it, run `SETUP.EXE` and click **INSTALL**, then unplug and replug the board.
3. **macOS:** the port appears as `/dev/cu.usbmodem...` or `/dev/cu.wchusbserial...`. No driver is needed.
4. **Linux:** the port appears as `/dev/ttyACM0`. If you get *permission denied*, add yourself to the `dialout` group (`sudo usermod -aG dialout $USER`), then log out and back in.

---

## 6. Step 2: Flash the firmware

### Path A (recommended): from the browser, no install

1. Close Arduino IDE or any serial monitor that might be using the port.
2. In **Chrome or Edge**, open **<https://espressif.github.io/esptool-js/>**.
3. Set **Baudrate** to `921600` and click **Connect**.
4. In the pop-up, pick **USB-Enhanced-SERIAL CH343 (COMx)** (macOS: `wchusbserial` or `usbmodem`) and click **Connect**.
5. The log shows your chip details (see [section 3](#3-check-your-board)).
   - If it says *Failed to connect*, put the board into download mode by hand: **hold BOOT, press and release RST, release BOOT**. Then click Connect again.
6. **First time only:** click **Erase Flash** and wait until it finishes (about 20 to 40 seconds). This clears any old program and old Wi-Fi settings.
7. In the flash table, set **Flash Address** to `0x0` and choose the file **`firmware/bin/EspHOLE_S3_full_0x0.bin`**.
8. Click **Program**. Wait for `Leaving...` / `Hash of data verified` (about 30 seconds).
9. Click **Disconnect**, then press the board's **RST** button.
10. The RGB LED now blinks **cyan, slowly**. That's setup mode. Go to Step 3.

### Path B: Arduino IDE (build from source)

Use this path if you want to change `config.h` (blocklist sources, allowlist, upstream DNS, LED brightness).

1. Install **Arduino IDE 2.x**.
2. Go to **File > Preferences > Additional boards manager URLs** and paste:
   ```
   https://espressif.github.io/arduino-esp32/package_esp32_index.json
   ```
3. Go to **Tools > Board > Boards Manager**, search **esp32**, and install **"esp32 by Espressif Systems"**. Version 4.0.0 was used to build this release, and 3.x also works.
4. **File > Open** and select `firmware/esphole_s3/esphole_s3.ino`. Three tabs open: `esphole_s3.ino`, `config.h` and `esphole.cpp`. **Don't rename the folder.** Arduino requires the folder name to match the `.ino` file.
5. Set the **Tools** menu exactly like this:

   | Tools menu | Value |
   |---|---|
   | Board | **ESP32S3 Dev Module** |
   | Port | your CH343 COM port |
   | USB CDC On Boot | **Disabled** |
   | CPU Frequency | 240MHz (WiFi) |
   | Flash Mode | QIO 80MHz |
   | Flash Size | **8MB (64Mb)** |
   | Partition Scheme | **8M with spiffs (3MB APP/1.5MB SPIFFS)** |
   | PSRAM | **QSPI PSRAM** |
   | Upload Speed | 921600 |
   | Erase All Flash Before Sketch Upload | Enabled the first time, then Disabled (keeps your Wi-Fi) |

6. Click **Upload** (the right-arrow button). The board switches to download mode by itself. If it hangs on `Connecting....`, hold **BOOT**, tap **RST**, then release **BOOT**.
7. Open **Tools > Serial Monitor** at **115200** baud and press **RST**. You should see:
   ```
   EspHOLE S3-2.2 starting
   [mem] list area: 380000 domains (1484 KB) in PSRAM
   [hw] PSRAM found (about 2000 KB free), flash 8 MB
   [setup] join Wi-Fi "EspHOLE-Setup" (password esphole123), then open http://192.168.4.1
   ```
   If it says `PSRAM NOT found`, recheck **PSRAM: QSPI PSRAM**.

No extra libraries are needed: everything comes with the esp32 boards package.

### Path C (advanced): esptool command line

```bash
pip install esptool
esptool --chip esp32s3 -p COM5 -b 921600 erase-flash
esptool --chip esp32s3 -p COM5 -b 921600 write-flash 0x0 firmware/bin/EspHOLE_S3_full_0x0.bin
```
Replace `COM5` with your port (`/dev/ttyACM0` on Linux, `/dev/cu.wchusbserial...` on macOS). On esptool 4.x the commands are spelled `erase_flash` and `write_flash`.

---

## 7. Step 3: Log in to your Wi-Fi from your phone

The board can stay on the PC, or move it to a USB charger now.

1. Check that the LED **blinks cyan slowly**.
2. On your phone, open Wi-Fi settings and join:
   - **Network:** `EspHOLE-Setup`
   - **Password:** `esphole123`
3. The setup page usually opens by itself. If it doesn't, open a browser and go to **`http://192.168.4.1`**.
4. Fill in the form:

   | Field | What to enter |
   |---|---|
   | Wi-Fi network | Pick your home network from the list (or type the name). Press **Scan again** if it's missing. |
   | Wi-Fi password | Your home Wi-Fi password. It's case sensitive. |
   | Fixed IP for EspHOLE | **Recommended.** Use the same first three numbers as your router, plus a free last number. For example, if your router is `192.168.1.1`, use `192.168.1.53`. To find your router's address: on your phone, open Wi-Fi > your network > *Router* or *Gateway*. Leave blank for automatic (then reserve the address in your router instead). |
   | Dashboard password | A password for the admin pages (user name is `admin`). The default is `esphole`. Please change it. |

5. Tap **Save and restart**.
6. Reconnect your phone to your **home** Wi-Fi.
7. Watch the LED:
   - **Blinking blue:** joining your Wi-Fi. With a fixed IP, the board restarts once on its first join to learn your router's settings. That's normal.
   - **Blinking white:** downloading the blocklist (next step).
   - **Green:** working.
   - **Slow cyan again:** the Wi-Fi password was wrong, or the network is 5 GHz only. Join `EspHOLE-Setup` and try again.

> Tip: with Path B you can skip the phone step by typing your Wi-Fi into `DEFAULT_WIFI_SSID` and `DEFAULT_WIFI_PASS` in `config.h` before uploading.

---

## 8. Step 4: The blocklist downloads by itself

You don't need to do anything here. On the first start with internet access, EspHOLE:

1. Downloads three lists from GitHub, about 5 MB of text in total. This takes 1 to 2 minutes, and the LED blinks white.

   | List | Domains | What it blocks |
   |---|---|---|
   | [HaGeZi Multi PRO](https://github.com/hagezi/dns-blocklists) | ~240,000 | Ads, trackers, telemetry, scams, malware. Updated every day. |
   | [kboghdady YouTube ads](https://github.com/kboghdady/youTube_ads_4_pi-hole) | ~16,000 | YouTube ad servers |
   | [Perflyst SmartTV](https://github.com/Perflyst/PiHoleBlocklist) | ~500 | Smart TV ads and tracking (Samsung, LG and others) |

2. Merges them into a sorted table of about **256,000 domains** (1 MB) in PSRAM.
3. Saves a copy in flash as `/blocklist.bin`.
4. Turns **green**.

**Weekly update.** Every week it downloads the lists again. You can also press **Update blocklist now** on the dashboard at any time.
- Blocking keeps working during the update: the board answers from the saved copy in flash while the new list downloads.
- If any list fails to download, the **old list is kept** and nothing changes.
- **Safety check:** if the new list is less than half the size of the current one (for example 35,000 instead of 255,000), the board keeps the current list. The dashboard shows a yellow note with a **Replace anyway** button, for when you really want the smaller list.
- With no list at all, it retries every 10 minutes.
- The dashboard button **Weekly auto-update: ON / OFF** turns the weekly download on or off. The setting is kept after a restart.

> **YouTube, honestly:** YouTube sends many video ads from the same servers as the videos. DNS blocking removes banner and tracking ads, and some video ads, but not all of them. For a browser, uBlock Origin works better for YouTube.

**Optional: use your own list built on a PC**

```bash
python3 tools/gen_blocklist.py                                  # default: StevenBlack list
python3 tools/gen_blocklist.py -s https://example.org/list.txt -s mylist.txt --max 350000
```
This writes `tools/data/blocklist.bin`. On the dashboard, use **Upload my own blocklist.bin** (user `admin`, your dashboard password).
- The upload **replaces** the current list. It doesn't add to it.
- Uploading **switches Weekly auto-update OFF** automatically, so your list is kept. Switch it back ON from the dashboard whenever you want the online lists again.
- Keep custom lists under about **350,000 domains**, so the copy fits in flash.

## 9. Step 5: Point your network at EspHOLE

The board blocks nothing until your devices use it as their DNS server.

### Option 1 (best): the router, so every device is covered

1. Log in to your router. The address is usually `192.168.1.1` or `192.168.0.1`, and it's often printed on the router's label.
2. Find **LAN** or **DHCP server** settings (sometimes under *Advanced > Network*).
3. Set **Primary DNS** to your EspHOLE IP, for example `192.168.1.53`.
4. Leave **Secondary DNS empty**, or set it to the same IP. If you put `8.8.8.8` there, devices will often skip EspHOLE.
5. Save. Then turn Wi-Fi off and on again on each device (or wait for its DHCP lease to renew).

On some ISP routers the DNS field is locked. If yours is, use Option 2.

### Option 2: one device at a time

| Device | Where |
|---|---|
| Windows 11 | Settings > Network & internet > Wi-Fi > *your network* > DNS server assignment > Edit > Manual > IPv4 > Preferred DNS = EspHOLE IP |
| macOS | System Settings > Wi-Fi > Details > DNS > `+` > EspHOLE IP |
| iPhone / iPad | Settings > Wi-Fi > (i) > Configure DNS > Manual > Add Server > EspHOLE IP (delete the others) |
| Android | Settings > Wi-Fi > *your network* > edit > Advanced > IP settings: Static > DNS 1 = EspHOLE IP |

### Things that bypass EspHOLE (turn them off)

- **Browser "secure DNS"** (DNS over HTTPS). Chrome: Settings > Privacy and security > Security > *Use secure DNS*: **Off**. Edge: same setting, under *Privacy*. Firefox: Settings > Privacy & Security > *DNS over HTTPS*: **Off**.
- **Android Private DNS:** Settings > Network > Private DNS > **Off**.
- **iCloud Private Relay** and **VPN apps** send DNS elsewhere. That's expected.

---

## 10. Step 6: Test it

1. Open **`http://esphole.local`** (or `http://192.168.1.53`, your fixed IP). The dashboard appears.
2. Type `googlesyndication.com` in **test a domain** and press **Check**. It should say **blocked**.
3. From a PC on your network, run:
   ```
   nslookup googlesyndication.com 192.168.1.53
   ```
   The answer should be `0.0.0.0`. Then run `nslookup google.com 192.168.1.53`, which should give a normal address.
4. Browse a few news sites. On the dashboard, **Blocked**, the chart and **Top blocked domains** start filling, and the LED flashes red on each block.

`esphole.local` works on Windows 10/11, macOS, iPhone and most Linux systems. Some Android phones don't support `.local` names, so use the IP there.

---

## 11. Daily use: LED, button and dashboard

### RGB LED

| LED | Meaning |
|---|---|
| Cyan, slow blink | Setup mode: join `EspHOLE-Setup` |
| Blue, fast blink | Connecting to your Wi-Fi |
| White, slow blink | Downloading the blocklist |
| Purple, fast blink | No blocklist yet (download failed, retrying every 10 minutes) |
| **Green** | Running and blocking |
| Amber | Blocking paused |
| Red flash | An ad or tracker was just blocked |
| White, fast blink | You are holding BOOT: keep holding to forget Wi-Fi |

If the LED never lights at all, some boards need the tiny **"RGB"** solder pad bridged. EspHOLE works fine without the LED, and you can set `USE_RGB_LED 0`.

### BOOT button (the board's own button)

| Action | Result |
|---|---|
| Short press | Pause / resume blocking |
| Hold **5 seconds** | Forget the Wi-Fi and restart in setup mode (LED cyan) |
| **RST** button | Restart (settings and blocklist are kept) |

### Dashboard (`http://esphole.local`)

![EspHOLE dashboard](docs/dashboard_preview.png)

*Preview with sample data. It works on phones too: the cards stack into two columns.*

**KPI cards** (update every 2 seconds)

| Card | What it tells you |
|---|---|
| Queries | Lookups since the last restart, and since install |
| Ads and trackers blocked | Blocked lookups since the last restart |
| Blocked % | Share of all lookups that were blocked |
| Queries / minute | Lookups in the last full minute, and how many were blocked |
| Devices (24 h) | Phones, PCs and TVs that used EspHOLE in the last 24 hours |
| Upstream answer time | Average time Cloudflare / Quad9 takes to answer. Blocked answers are instant. |
| Domains in blocklist | List size, how full the list area is (limit 380,000), where it is stored and when it was loaded |
| Blocked since install | Total blocked since the first start. Saved in flash every 30 minutes, so it survives restarts. |

**Charts and lists** (update every 5 seconds)

| Panel | What it shows |
|---|---|
| Queries over time | Stacked bars: allowed (blue) and blocked (orange). **Last hour** = 1-minute bars, **24 hours** = 5-minute bars. Hover or tap a bar for its numbers. |
| Blocked share (24 h) | Donut with the blocked percentage, plus query types (A = IPv4, AAAA = IPv6, HTTPS, PTR) |
| Top blocked domains | The 10 most blocked names: shows which apps and devices try to track you most |
| Top allowed domains | The 10 most used normal names |
| Top devices | The 10 busiest devices (by IP address), with their blocked % |
| Query log | The last 50 lookups: how long ago, device, type, domain, blocked or allowed. Filter by **Blocked**, or type a domain or IP. |
| System | Wi-Fi signal, upstream DNS health, slowest answer, free PSRAM / RAM, flash storage |

**Controls**

| Button | What it does |
|---|---|
| Pause / Resume blocking | Same as a short press on BOOT |
| Update blocklist now | Downloads the lists again |
| Weekly auto-update: ON / OFF | Turns the weekly download on or off (kept after a restart) |
| Replace anyway | Appears only after the safety check refused a much smaller list |
| Test a domain | Checks whether a name is on the blocklist |
| Wi-Fi, fixed IP and password | Change network, IP or dashboard password |
| Upload my own blocklist.bin | Load a list made with `gen_blocklist.py` (replaces the current list and turns weekly auto-update OFF) |
| Reset statistics | Sets all counters, charts and top lists to zero (including "since install") |
| Restart | Restarts the board (totals are saved first) |

All statistics except "since install" start from zero after a restart or power cut. The board has no clock: the chart's time labels come from your phone or PC.

Viewing the dashboard is open to anyone on your network. **Buttons that change something ask for user `admin` and your dashboard password.**

---

## 12. Changing settings later

| You want to | Do this |
|---|---|
| Move to a new router or change the Wi-Fi password | Dashboard > *Wi-Fi, fixed IP and password*. If the old Wi-Fi is already gone, hold **BOOT for 5 s** and repeat Step 3. |
| Change the fixed IP | Dashboard > *Wi-Fi, fixed IP and password*, then update the router's DNS (Step 5) |
| Change the dashboard password | Same page, "Dashboard password" |
| Add or remove blocklist sources, allow a domain, change the upstream DNS, LED brightness, weekly update | Edit `config.h` and upload with Arduino IDE (Path B, with *Erase All Flash* **Disabled** so your Wi-Fi is kept) |
| Start completely fresh | Web flasher > **Erase Flash**, then flash again (Step 2) |

Useful `config.h` settings:

| Setting | Default | Meaning |
|---|---|---|
| `BLOCKLIST_SOURCES[]` | HaGeZi PRO, kboghdady YouTube, Perflyst SmartTV | URLs of hosts files, domain lists or adblock `\|\|domain^` lists. StevenBlack and GoodbyeAds YouTube are included as optional lines: remove the `//` to turn them on. |
| `BLOCKLIST_AUTO_UPDATE_HOURS` | 168 | Re-download interval. 0 = manual only. The dashboard ON/OFF button overrides it without reflashing. |
| `ALLOWLIST[]` | 4 entries | Domains never blocked (with their subdomains) |
| `UPSTREAM_DNS_1` / `_2` | 1.1.1.1 / 9.9.9.9 | Where allowed lookups go |
| `BLOCK_SUBDOMAINS` | 1 | Also block subdomains of listed domains |
| `SETUP_AP_SSID` / `SETUP_AP_PASS` | EspHOLE-Setup / esphole123 | Setup network name and password |
| `LED_BRIGHTNESS` | 12 | 0 to 255 |
| `USE_RGB_LED` | 1 | 0 = LED off (for bedrooms) |

---

### Updating the firmware

Your Wi-Fi, fixed IP, dashboard password and saved blocklist are kept.

1. Download the new `firmware/bin/EspHOLE_S3_full_0x0.bin` from this repository.
2. Open <https://espressif.github.io/esptool-js/>, click **Connect** and pick the CH343 port.
3. **Don't press Erase Flash.**
4. Flash Address `0x0`, choose the file, click **Program**.
5. Press **RST**. The top right of the dashboard shows the new version (`fw S3-2.2`).

Changes in **S3-2.2**:
- New dashboard: 8 KPI cards, a queries-over-time chart (last hour / 24 hours), blocked-share donut, query types, top blocked and allowed domains, top devices, a searchable query log and a system panel.
- "Blocked since install" total, saved in flash.
- Fixed *list was cut: too big*: the board now reserves one fixed 1.5 MB list area at startup and reuses it for every update. Memory splitting up over time can't cut the list any more. Limit: 380,000 domains.
- Safety check: a downloaded list less than half the current size is refused, with a **Replace anyway** button.

Changes in **S3-2.1**:
- Fixed *flash full, kept in RAM only*: when flash has no room for two copies, the old copy is replaced, so the new list is always saved.
- Big lists download properly: PSRAM is freed during the download while blocking continues from the flash copy.
- If any list fails to download, the old list is kept.
- New default lists: HaGeZi PRO + kboghdady YouTube + Perflyst SmartTV (about 256,000 domains, up from 82,000).
- New dashboard button: **Weekly auto-update ON / OFF**. Uploading your own list switches it OFF.

## 13. Troubleshooting

| Problem | Fix |
|---|---|
| No COM port on Windows | Try another USB-C cable (data, not charge-only). Use the **COM** port beside the CH343P chip. Install the CH343 driver (Step 1). |
| Web flasher: *Failed to connect* | Close Arduino IDE or other serial monitors. Hold **BOOT**, tap **RST**, release **BOOT**, then Connect. Try baud 115200. |
| Arduino: `PSRAM NOT found` | Tools > PSRAM > **QSPI PSRAM** (not OPI) for this N8R2 board. |
| Arduino: `LittleFS mount failed` | Tools > Partition Scheme > **8M with spiffs**. |
| Arduino can't find the sketch | Keep `esphole_s3.ino` inside a folder named `esphole_s3`. |
| `EspHOLE-Setup` doesn't show on the phone | Press RST and wait 10 s. If the LED is not cyan, hold BOOT for 5 s. |
| Setup page doesn't open | Browse to `http://192.168.4.1`. Turn off mobile data while setting up. |
| My home Wi-Fi isn't in the list | It may be 5 GHz only. Enable 2.4 GHz on the router (or a separate 2.4 GHz SSID). |
| Back to slow cyan after saving | Wrong Wi-Fi password, or out of range. Repeat Step 3. |
| LED purple for a long time | No internet from the board, or GitHub is blocked. Check the dashboard's *List* status line, then press **Update blocklist now**. |
| Dashboard: *update failed (1 of 3 lists), old list kept* | One list server didn't answer. Nothing was lost. Press **Update blocklist now** later. |
| Dashboard: *flash full, kept in RAM only* | Fixed in firmware S3-2.1: flash the new `EspHOLE_S3_full_0x0.bin` (see [Updating the firmware](#updating-the-firmware)). |
| Dashboard: *list was cut: too big* | Fixed in firmware S3-2.2 (fixed list area). Flash the new `EspHOLE_S3_full_0x0.bin`. |
| Dashboard: *limit 380000 reached: the rest was skipped* | Your sources add up to more than 380,000 domains. Remove a source in `config.h`. |
| Dashboard: yellow note *new list has only ... kept the current list* | The download was much smaller than your current list, probably a broken source. Wait and press **Update blocklist now** again, or press **Replace anyway** if you really want it. |
| Counters went back to zero | Normal after a restart or power cut. "Blocked since install" is kept (saved every 30 minutes). |
| Dashboard: *too big for flash: lost on restart* | The list is over about 350,000 domains. Remove a source in `config.h`, or upload a smaller list. |
| My uploaded list disappeared | The weekly update replaced it. Upload again: this now switches Weekly auto-update OFF so it stays. |
| Dashboard works but nothing is blocked | The device isn't using EspHOLE for DNS. Check Step 5, and turn off browser *secure DNS* and Android *Private DNS*. |
| A site or app broke | Pause with the BOOT button to confirm. Test its domains on the dashboard, add them to `ALLOWLIST` in `config.h` and re-upload. |
| `esphole.local` doesn't open | Use the IP address. Some Android phones don't support `.local`. |
| Internet stops when the board is unplugged | Expected when the router points only to EspHOLE. Keep it on a reliable charger, or add a second DNS on the router (devices may then skip blocking at times). |
| Serial log for help | Arduino Serial Monitor, or the web flasher's *Console* tab, at **115200** baud. |

---

## 14. Capacity, limits and security

| Item | Value |
|---|---|
| Blocklist in PSRAM | Up to 380,000 domains (fixed 1.5 MB area reserved at startup) |
| Blocklist copy in flash | Up to about 350,000 domains (1.5 MB LittleFS) |
| Default lists (HaGeZi PRO + YouTube + SmartTV) | About 256,000 domains (~1 MB) |
| Firmware size | 1.24 MB of the 3.3 MB app partition |
| Lookup time | Microseconds (binary search in PSRAM) |
| Lookups in flight | 64 at once (plenty for a home) |
| Suitable for | Homes and small offices with up to about 30 devices |

Security notes:

- **Change the dashboard password** in Step 3. The setup password `esphole123` only protects the temporary setup network.
- The board downloads public blocklists over HTTPS **without checking the certificate**. Nothing private is sent, and a fake list could at worst block or unblock domains. Use the PC script with your own files if that matters to you.
- Keep EspHOLE inside your home network. **Never forward port 53 or 80 to it from the internet.**
- DNS blocking doesn't remove ads served from the same domain as the content (for example, YouTube video ads).

---

## 15. How this release was tested

- Compiled with **Arduino-ESP32 4.0.0** for *ESP32S3 Dev Module* (8 MB flash, QSPI PSRAM, *8M with spiffs*), with zero warnings at `-Wall`. The prebuilt `.bin` files come from that build.
- The on-board list parser was tested against the live StevenBlack hosts file, and gives **exactly the same 81,682 domains** as `tools/gen_blocklist.py`. Uploaded and downloaded lists therefore behave the same.
- Firmware S3-2.2: the statistics code (history buckets, top lists, device table, query log) was unit-tested on a PC with memory and undefined-behaviour checkers. The dashboard was checked in desktop and phone layouts with sample data.
- Firmware S3-2.1: the parser was run on the three default lists (HaGeZi PRO, kboghdady YouTube, Perflyst SmartTV) and gives **255,860 unique domains (999 KB)**, which fits PSRAM and flash. It also confirmed that `youtube.com`, `www.youtube.com` and `googlevideo.com` are not blocked.
- The DNS engine and dashboard come from the original EspHOLE build.

---

## License

Copyright (C) 2026 Ramy Reda

EspHOLE is free software, released under the **GNU General Public License v3.0** (GPL-3.0-or-later). See [LICENSE](LICENSE) for the full text.

In plain words:
- You can use it, study it, change it and share it, including commercially.
- If you share it or a changed version (source or firmware `.bin`), you must also share the full source code under the same GPL-3.0 license, and keep the copyright and license notices.
- It comes with **no warranty**.

The blocklists the board downloads (HaGeZi, kboghdady, Perflyst, StevenBlack and others) belong to their own authors and keep their own licenses.
