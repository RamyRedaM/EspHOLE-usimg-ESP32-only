# EspHOLE S3: zero-solder network ad blocker

**A Pi-hole style ad and tracker blocker on an ESP32-S3 board. All you need is the board and one USB-C cable. No soldering, no breadboard, no wires.**

EspHOLE is a small DNS server. Every phone, PC and TV in your home asks it for the address of every website. Ad and tracker names get the answer `0.0.0.0`, so they never load. Every other name is passed to Cloudflare (1.1.1.1), with Quad9 (9.9.9.9) as backup.

## The real thing: zero soldering, just the ESP32

![EspHOLE running on a real ESP32-S3 board, with its live dashboard](docs/real_build.jpg)

*A real EspHOLE at work. On the right: the ESP32-S3 board hanging from its single USB-C cable, with the green status light on. No soldering, no wires, no extra parts. On the screen: the live dashboard, 5 minutes after start, with **255,181 ad and tracker domains** loaded and **28% of all lookups already blocked** (firmware S3-2.2).*

- **Hardware:** one ESP32-S3 board and one USB-C cable. That's all.
- **Blocks** ads, trackers, telemetry and Smart TV spying for every device in your home.
- **Dashboard:** tracks everything live. Queries, blocked %, a timeline chart, top blocked domains, top devices with names, a full query log, one-tap Allow / Block, and firmware updates over Wi-Fi.

---

## What's new in S3-3.0

The biggest update so far: faster, safer and harder to get around. Every function was reviewed, see the [full audit](docs/AUDIT_S3-3.0.md).

| New feature | What it means for you |
|---|---|
| **DNS in its own task** | Lookups never wait for the dashboard. No more "Dropped" packets or 2-second answers when the board is busy. |
| **DNS cache** | Repeated lookups are answered instantly from memory (often 40 to 50% of all traffic). New card: *Answered instantly*. |
| **Zero wrong blocks** | New list format with 46-bit fingerprints: 0 wrong blocks in 2 million test lookups (the old format had 154). |
| **More lists, fewer bypasses** | StevenBlack and the HaGeZi DoH list added (3,600 encrypted-DNS servers that apps use to sneak past). About 313,000 domains. |
| **IPv6** | EspHOLE answers over IPv6 too, so devices can't leak around it. |
| **Real 4 AM schedule** | Internet time: the list updates every 7 days at 4 AM your time, even after restarts. The dashboard shows the last and next update. |
| **One-tap Allow / Block** | Buttons in the log and top lists, plus your own *Always allow* / *Always block* lists. No reflash. |
| **Device names** | Names come from your router automatically. Tap one to rename it. |
| **Firmware update over Wi-Fi** | Install new versions from the dashboard. No USB cable needed. |
| **Private and secure** | Login for every page, protection against malicious websites pressing buttons for you, answers only your home network. |
| **Small fixes** | Correct Wi-Fi signal, clear list status, 24-hour chart kept across restarts. |

**Live KPIs and the 24-hour chart.** Eight cards, including the new *Answered instantly* (cache) and *Blocked since install*:

![KPI cards and queries chart](docs/screens/kpi_chart.png)

**Query log with one-tap Allow / Block, and the System panel** (IPv6 addresses, cache hit rate, upstream health, busy drops, internet clock):

![Query log, controls and system panel](docs/screens/log_system.png)

**Your own lists and firmware update over Wi-Fi:**

![Your lists, settings and firmware update](docs/screens/lists_settings.png)

**On a phone** the cards stack into two columns, and the log colours each domain by result (red = blocked, teal = cached):

<img src="docs/screens/phone.png" alt="EspHOLE dashboard on a phone" width="600">

*Screenshots of the S3-3.0 dashboard with sample data.*

---

### How it is connected

![EspHOLE S3 schematic](docs/EspHOLE_S3_schematic.png)

---

## Contents

- [What's new in S3-3.0](#whats-new-in-s3-30)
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

- The blocklist (about **313,000 ad, tracker, YouTube-ad, Smart TV and DoH-bypass domains**, from five GitHub lists) is **downloaded by the ESP32 itself**. It sits in the 2 MB PSRAM as 46-bit fingerprints, so every lookup takes microseconds and wrong blocks are practically impossible.
- Answers from Cloudflare are **cached**, so repeated lookups are answered instantly (often half of all traffic).
- A copy of the list is saved in flash, so it survives power cuts. The list refreshes itself **once a week at 4 AM** (internet time).
- Blocking `ads.example.com` also blocks `x.ads.example.com`.
- **Your own lists:** tap *Allow* or *Block* next to any domain in the dashboard. No reflash needed.
- Works over **IPv4 and IPv6**, and answers only devices on your home network.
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
| `firmware/bin/EspHOLE_S3_full_0x0.bin` | Complete firmware, one file | **Web flasher** (Path A) or esptool, at address **0x0** | First install (Step 2) |
| `firmware/bin/esphole_app_0x10000.bin` | The EspHOLE program only | **Dashboard > Firmware update** (over Wi-Fi), or esptool at **0x10000** | Later updates |
| `firmware/bin/bootloader_0x0.bin`, `partitions_0x8000.bin`, `boot_app0_0xe000.bin` | Bootloader, partition table, OTA selector | esptool / Flash Download Tool at the address in the name | Only if you flash the parts separately |
| `firmware/bin/SHA256SUMS.txt` | Checksums of the files above | Any SHA-256 tool | Optional check |
| `firmware/esphole_s3/esphole_s3.ino` | Sketch to open in Arduino IDE (the other files open as tabs) | **Arduino IDE** (Path B) | Build from source |
| `firmware/esphole_s3/config.h` | Defaults: lists, update time, cache, upstream DNS, LED | Arduino IDE | Only to change defaults |
| `firmware/esphole_s3/*.cpp, *.h` | The firmware, in modules (map in `esphole.h`) | Arduino IDE | Reading / changing the code |
| `firmware/dashboard/dashboard.html` | The dashboard page (source) | Any editor, then `tools/embed_dashboard.py` | Only to change the dashboard |
| `tools/gen_blocklist.py` | Builds a custom `blocklist.bin` on your PC | **Python 3** | Optional |
| `tools/embed_dashboard.py` | Puts the dashboard into the firmware (`web_pages.h`) | Python 3 | After editing the dashboard |
| `tests/` | Unit tests of the core logic, and a reference list builder | `make -C tests` (g++) | For developers |
| `docs/AUDIT_S3-3.0.md` | Function-by-function audit of this release | Any viewer | Reference |
| `docs/EspHOLE_S3_schematic.png` / `.svg` | Circuit schematic and connection diagram | Any image viewer / browser | Reference |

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
4. **File > Open** and select `firmware/esphole_s3/esphole_s3.ino`. Several tabs open (`esphole_s3.ino`, `config.h`, `main.cpp` and the other modules). **Don't rename the folder.** Arduino requires the folder name to match the `.ino` file.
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
   EspHOLE S3-3.0 starting
   [hw] PSRAM found (about 2000 KB free), flash 8 MB
   [mem] list area: 340000 domains (1392 KB) in PSRAM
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

1. Downloads five lists from GitHub (about 6 MB of text) twice: once to count, once to store. This takes 2 to 4 minutes, and the LED blinks white.

   | List | Domains | What it blocks |
   |---|---|---|
   | [HaGeZi Multi PRO](https://github.com/hagezi/dns-blocklists) | ~240,000 | Ads, trackers, telemetry, scams, malware. Updated every day. |
   | [StevenBlack hosts](https://github.com/StevenBlack/hosts) | ~80,000 | Adds about 70,000 ad and malware domains not in HaGeZi |
   | [kboghdady YouTube ads](https://github.com/kboghdady/youTube_ads_4_pi-hole) | ~16,000 | YouTube ad servers |
   | [Perflyst SmartTV](https://github.com/Perflyst/PiHoleBlocklist) | ~500 | Smart TV ads and tracking (Samsung, LG and others) |
   | [HaGeZi DoH bypass](https://github.com/hagezi/dns-blocklists) | ~3,600 | Encrypted-DNS servers, so apps and browsers can't go around EspHOLE |

2. Merges them into one table of about **313,000 domains** (1.3 MB) in PSRAM. If the lists contain many duplicates, it reads them a third time to fit every unique domain.
3. Saves a copy in flash as `/blocklist.bin`.
4. Turns **green**.

**Automatic update.** Every 7 days, at 4 AM your time, it downloads the lists again. The board gets the time from the internet and your time zone from the dashboard (open it once). You can also press **Update blocklist now** at any time.
- Blocking keeps working during the update: the board answers from the saved copy in flash while the new list downloads.
- If any list fails to download, the **old list is kept** and nothing changes.
- **Safety check:** if the new list is less than half the size of the current one, the board keeps the current list. The dashboard shows a yellow note with a **Replace anyway** button.
- If the board was off at 4 AM, it catches up the next day. With no list at all, it retries every 10 minutes.
- The dashboard button **Automatic update: ON / OFF** turns it on or off. The setting is kept after a restart.

> **YouTube, honestly:** YouTube sends many video ads from the same servers as the videos. DNS blocking removes banner and tracking ads, and some video ads, but not all of them. For a browser, uBlock Origin works better for YouTube.

**Optional: use your own list built on a PC**

```bash
python3 tools/gen_blocklist.py                                  # same five lists as the board
python3 tools/gen_blocklist.py -s https://example.org/list.txt -s mylist.txt
```
This writes `tools/data/blocklist.bin` in the new **EHB2** format (byte-for-byte the same as the board would build from the same lists). Upload it from **Dashboard > Settings > Upload my own blocklist.bin**.
- The upload **replaces** the current list. It doesn't add to it. To add just a few domains, use **Your lists** instead.
- The file is fully checked before it replaces anything. A bad file is refused and your current list stays.
- Uploading **switches Automatic update OFF**, so your list is kept.
- Limit: **340,000 domains**. Old files from firmware S3-2.x (EHB1) still work, but please rebuild them with the new tool.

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

### IPv6: stop the leak

If your internet provider gives you IPv6 (common with e& and du), the router also announces **itself** as a DNS server over IPv6, and devices prefer it. Check on a Windows PC with `ipconfig /all`: if **DNS Servers** shows `fe80::1` or another IPv6 address next to your EspHOLE IP, lookups are escaping. Fix it in **one** of these ways:

- **Best:** in the router's IPv6 / LAN settings, set the IPv6 DNS server to EspHOLE's IPv6 address (shown in **Dashboard > System > Address**). EspHOLE answers over IPv6 too.
- **Or:** turn off the IPv6 DNS announcement (RDNSS / DHCPv6 DNS), or IPv6 on the LAN.
- **Or, per PC:** Wi-Fi adapter properties > uncheck *Internet Protocol Version 6*.

### Things that bypass EspHOLE (turn them off)

- EspHOLE now blocks the well-known DoH servers (dns.google, cloudflare-dns.com and about 3,600 more), so most browsers fall back to it by themselves. If a browser still bypasses it, turn it off by hand:
- **Browser "secure DNS"** (DNS over HTTPS). Chrome: Settings > Privacy and security > Security > *Use secure DNS*: **Off**. Edge: same setting, under *Privacy*. Firefox: Settings > Privacy & Security > *DNS over HTTPS*: **Off**.
- **Android Private DNS:** Settings > Network > Private DNS > **Off**.
- **iCloud Private Relay** and **VPN apps** send DNS elsewhere. That's expected.

---

## 10. Step 6: Test it

1. Open **`http://esphole.local`** (or `http://192.168.1.53`, your fixed IP). Log in with user **`admin`** and your dashboard password. The dashboard appears.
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

*The full S3-3.0 dashboard (sample data). On phones the cards stack into two columns: see [What's new in S3-3.0](#whats-new-in-s3-30).*

The dashboard asks for the login (user `admin`). That keeps your family's browsing history private from guests on your Wi-Fi.

**KPI cards** (update every 2 seconds)

| Card | What it tells you |
|---|---|
| Queries | Lookups since the last restart, and since install |
| Ads and trackers blocked | Blocked lookups since the last restart (and how many by your own list) |
| Blocked % | Share of all lookups that were blocked (5 to 30% is normal for a home) |
| Queries / minute | Lookups in the last full minute, and how many were blocked |
| Devices (24 h) | Phones, PCs and TVs that used EspHOLE in the last 24 hours |
| Answered instantly | Share of allowed lookups answered from the cache, and the average time of the others |
| Domains in blocklist | List size, how full the list area is (limit 340,000) and where it is |
| Blocked since install | Total blocked since the first start. Saved in flash every 30 minutes. |

**Charts and lists** (update every 5 seconds)

| Panel | What it shows |
|---|---|
| Queries over time | Stacked bars: allowed (blue) and blocked (orange). **Last hour** = 1-minute bars, **24 hours** = 5-minute bars. The 24-hour chart is kept across restarts. Hover or tap a bar for its numbers. |
| Blocked share (24 h) | Donut with the blocked percentage, plus query types (A = IPv4, AAAA = IPv6, HTTPS, PTR) |
| Top blocked domains | The 10 most blocked names, each with an **Allow** button |
| Top allowed domains | The 10 most used normal names, each with a **Block** button |
| Top devices | The 12 busiest devices with their blocked %. Names come from your router automatically; **tap a name to rename** it. |
| Query log | The last 50 lookups: when, device, type, domain, result (*allowed*, *cached*, *blocked*, *blocked by you*) and an **Allow / Block** button. Filter by **Blocked**, or type a domain, device name or IP. |
| System | Wi-Fi signal, IPv4 / IPv6 addresses, upstream DNS health, cache, busy drops, refused, clock, memory, flash |

**Controls and settings**

| Button | What it does |
|---|---|
| Pause / Resume blocking | Same as a short press on BOOT |
| Update blocklist now | Downloads the lists again |
| Automatic update: ON / OFF | Turns the weekly 4 AM update on or off (kept after a restart) |
| Replace anyway | Appears only after the safety check refused a much smaller list |
| Test a domain | Says if a name is allowed, blocked by the blocklist, or by your list |
| **Your lists** | *Always allow* / *Always block* a domain and its subdomains (up to 256 each). Checked before the blocklist, work at once, kept after restarts. |
| Wi-Fi, fixed IP and password | Change network, IP or dashboard password |
| Upload my own blocklist.bin | Replace the list with one made by `gen_blocklist.py` |
| **Firmware update** | Install a new `esphole_app_0x10000.bin` over Wi-Fi. Settings, lists and names are kept. |
| Reset statistics | Sets all counters, charts and top lists to zero (including "since install") |
| Restart | Restarts the board (totals and chart are saved first) |

## 12. Changing settings later

| You want to | Do this |
|---|---|
| Move to a new router or change the Wi-Fi password | Dashboard > *Wi-Fi, fixed IP and password*. If the old Wi-Fi is already gone, hold **BOOT for 5 s** and repeat Step 3. |
| Change the fixed IP | Dashboard > *Wi-Fi, fixed IP and password*, then update the router's DNS (Step 5) |
| Change the dashboard password | Same page, "Dashboard password" |
| Allow or block a single domain | Dashboard: **Allow / Block** buttons, or **Your lists** |
| Name a device | Dashboard > Top devices: tap the name |
| Add or remove blocklist sources, change the update hour, cache size, upstream DNS, LED brightness | Edit `config.h` and build with Arduino IDE (Path B), then install via **Firmware update** or USB |
| Start completely fresh | Web flasher > **Erase Flash**, then flash again (Step 2) |

Useful `config.h` settings:

| Setting | Default | Meaning |
|---|---|---|
| `BLOCKLIST_SOURCES[]` | HaGeZi PRO, StevenBlack, kboghdady YouTube, Perflyst SmartTV, HaGeZi DoH | URLs of hosts files, domain lists or adblock `\|\|domain^` lists. GoodbyeAds YouTube is included as an optional line. |
| `LIST_CAP` | 340000 | Most domains the board keeps (PSRAM 1.42 MB, flash copy up to 1.36 MB) |
| `BLOCKLIST_AUTO_UPDATE_HOURS` / `UPDATE_HOUR` | 168 / 4 | Update every 7 days at 4 AM. 0 hours = never. |
| `ALLOWLIST[]` | 4 entries | Built-in domains never blocked (add your own from the dashboard instead) |
| `UPSTREAM_DNS_1` / `_2` | 1.1.1.1 / 9.9.9.9 | Where allowed lookups go (Quad9 if Cloudflare stops answering; Cloudflare is tried again after 10 minutes) |
| `CACHE_SLOTS` / `CACHE_RING_KB` | 2048 / 160 | DNS cache size |
| `CACHE_MAX_TTL` / `CACHE_NEG_TTL` | 3600 / 120 | Longest time an answer / a "does not exist" answer is kept |
| `LAN_ONLY` | 1 | Answer only devices on your home network |
| `ENABLE_IPV6` | 1 | Also answer DNS over IPv6 |
| `PUBLIC_DASHBOARD` | 0 | 1 = anyone on your Wi-Fi may view the dashboard (actions still need the password) |
| `BLOCK_SUBDOMAINS` | 1 | Also block subdomains of listed domains |
| `SETUP_AP_SSID` / `SETUP_AP_PASS` | EspHOLE-Setup / esphole123 | Setup network name and password |
| `LED_BRIGHTNESS` / `USE_RGB_LED` | 12 / 1 | LED brightness (0 to 255), 0 = LED off |

---

### Updating the firmware

Your Wi-Fi, fixed IP, password, lists, device names and saved blocklist are kept.

**Over Wi-Fi (S3-3.0 and later):** download `firmware/bin/esphole_app_0x10000.bin`, then **Dashboard > Settings > Firmware update > Install**. The board checks the file, installs it and restarts (about 30 seconds). If you choose the wrong file (for example the full 0x0 image), it refuses it and nothing changes.

**Over USB (first time, or from S3-2.x):**
1. Download `firmware/bin/EspHOLE_S3_full_0x0.bin`.
2. Open <https://espressif.github.io/esptool-js/>, click **Connect** and pick the CH343 port.
3. **Don't press Erase Flash.**
4. Flash Address `0x0`, choose the file, click **Program**.
5. Press **RST**. The top right of the dashboard shows the new version (`fw S3-3.0`).

After updating from S3-2.x, your old list keeps working. The board converts it to the new format about 2 minutes after start (it downloads the lists again).

Changes in **S3-3.0** (full details in [docs/AUDIT_S3-3.0.md](docs/AUDIT_S3-3.0.md)):
- **No more lost lookups:** DNS now runs in its own task with a 48-packet pool, separate from the dashboard. Up to 256 lookups can wait for Cloudflare at once (was 64), and the oldest is given up instead of dropping new ones.
- **DNS cache:** repeated lookups are answered instantly from memory.
- **No more wrong blocks:** new list format with 46-bit fingerprints. In a test of 2 million random names, the old format wrongly blocked 154, the new one 0.
- **IPv6:** EspHOLE answers over IPv6 too, so the router can announce it.
- **More lists:** StevenBlack and the HaGeZi DoH bypass list added (about 313,000 domains).
- **Real schedule:** internet time, update at 4 AM every 7 days, catches up if missed. The dashboard shows when the list was updated and when the next update is.
- **Privacy and security:** dashboard behind the login, CSRF protection on every button, answers only your home network, upstream answers must match the question that was asked.
- **Your lists:** Allow / Block buttons, plus "always allow / always block" lists, without reflashing.
- **Device names** from your router, or your own names.
- **Firmware update over Wi-Fi** from the dashboard.
- **Smaller fixes:** correct Wi-Fi signal (no more "2 dBm"), clear list status instead of "idle", 24-hour chart kept across restarts, safe uploads (checked before anything is replaced).
- **Code:** split into modules, core logic unit-tested on a PC, `gen_blocklist.py` defaults to the same lists as the board.

Changes in **S3-2.2**: new dashboard with charts and KPIs, "blocked since install", fixed list area, safety check for much smaller lists.

Changes in **S3-2.1**: fixed *flash full*, big lists download properly, old list kept on failure, HaGeZi PRO + YouTube + SmartTV lists, auto-update button.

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
| Dashboard: *update failed (...), old list kept* | One list server didn't answer. Nothing was lost. Press **Update blocklist now** later. |
| The browser keeps asking for a password | User is `admin`, password is the one from the setup page (default `esphole`). Forgot it? Hold BOOT 5 s and set up again (the blocklist and your lists are kept). |
| *Blocked: this request did not come from the EspHOLE page* | A button was pressed from another site or an old bookmark. Open `http://esphole.local` and try again. |
| Firmware update: *This is not the app file* | Use `esphole_app_0x10000.bin`, not `EspHOLE_S3_full_0x0.bin`. |
| A device name is wrong or missing | Tap it under Top devices and type a name. Names from the router need the router to answer reverse lookups. |
| *next update once the clock is synced* | The board couldn't reach an internet time server yet. It updates by uptime meanwhile. |
| Dashboard: *flash full, kept in RAM only* | Fixed in firmware S3-2.1: flash the new `EspHOLE_S3_full_0x0.bin` (see [Updating the firmware](#updating-the-firmware)). |
| Dashboard: *list was cut: too big* | Fixed in firmware S3-2.2 (fixed list area). Flash the new `EspHOLE_S3_full_0x0.bin`. |
| Dashboard: *limit 340000 reached, ... skipped* | Your sources add up to more than 340,000 unique domains. Remove a source in `config.h`. |
| Dashboard: yellow note *new list has only ... kept the current list* | The download was much smaller than your current list, probably a broken source. Wait and press **Update blocklist now** again, or press **Replace anyway** if you really want it. |
| Counters went back to zero | Normal after a restart or power cut. "Blocked since install" is kept (saved every 30 minutes). |
| Dashboard: *could not save to flash: lost on restart* | Flash is too full. Remove a source in `config.h` or upload a smaller list. |
| My uploaded list disappeared | The weekly update replaced it. Upload again: this now switches Weekly auto-update OFF so it stays. |
| Dashboard works but nothing is blocked | The device isn't using EspHOLE for DNS. Check Step 5, and turn off browser *secure DNS* and Android *Private DNS*. |
| A site or app broke | Pause with the BOOT button to confirm. Find its blocked domains in the **Query log** (filter *Blocked*) and press **Allow**. |
| `esphole.local` doesn't open | Use the IP address. Some Android phones don't support `.local`. |
| Internet stops when the board is unplugged | Expected when the router points only to EspHOLE. Keep it on a reliable charger, or add a second DNS on the router (devices may then skip blocking at times). |
| Serial log for help | Arduino Serial Monitor, or the web flasher's *Console* tab, at **115200** baud. |

---

## 14. Capacity, limits and security

| Item | Value |
|---|---|
| Blocklist | Up to 340,000 domains (1.42 MB PSRAM area reserved at startup, copy in flash) |
| Default lists | About 313,000 domains (1.3 MB) |
| Wrong blocks (false positives) | About 1 in 70 billion lookups (46-bit fingerprints) |
| DNS cache | 2,048 answers / 160 KB, kept for their own expiry time (max 1 hour) |
| Lookups waiting for Cloudflare | 256 at once; DNS packets buffered: 48 + 32 |
| Your lists | 256 allowed + 256 blocked domains; 64 device names |
| Firmware size | 1.29 MB of the 3.3 MB app partition (second partition used for Wi-Fi updates) |
| PSRAM use | List 1.42 MB, cache 0.21 MB, packet pool 0.07 MB, your lists 0.03 MB (about 0.3 MB free) |
| Suitable for | Homes and small offices with up to about 50 devices |

Not supported: DNS over TCP (only needed for very large answers), DNSSEC validation, DHCP server.

Security notes:

- **Change the dashboard password** in Step 3. The setup password `esphole123` only protects the temporary setup network.
- The dashboard login is HTTP Basic over your local Wi-Fi (no HTTPS on the ESP32). Use it only at home.
- Every button checks that the request came from the EspHOLE page itself, so a malicious website can't use your saved login.
- EspHOLE answers only devices on your network (private IPv4 ranges, IPv6 link-local / unique-local, and your own IPv6 prefix). **Never forward port 53 or 80 to it from the internet.**
- Answers from Cloudflare / Quad9 are accepted only from the server that was asked, with a random 16-bit ID, from a random local port, and only if they answer the exact question that was asked.
- The board downloads public blocklists over HTTPS **without checking the certificate**. Nothing private is sent, and a fake list could at worst block or unblock domains (the safety check catches lists that shrink a lot).
- DNS blocking doesn't remove ads served from the same domain as the content (for example, YouTube video ads).

---

## 15. How this release was tested

Firmware **S3-3.0**:
- Compiled with **Arduino-ESP32 4.0.0** for *ESP32S3 Dev Module* (8 MB flash, QSPI PSRAM, *8M with spiffs*), with **zero warnings** at `-Wall`. The `.bin` files come from that build.
- The core logic (`core.cpp`: hashing, list format, builder, parser, DNS packets, cache, network checks) has **77 unit-test checks** in `tests/`, run on a PC with AddressSanitizer and UndefinedBehaviorSanitizer, plus 300,000 random-packet fuzz rounds.
- On the five real default lists, the builder stores **all 313,097 unique domains** and finds every one of them again. In 2 million random lookups: **0 false blocks** with the new format, **154** with the old one.
- `tools/gen_blocklist.py` and the board's builder produce **byte-for-byte identical** files from the same lists (same SHA-256).
- The dashboard was checked in desktop and phone layouts with sample data, with no JavaScript errors.
- A function-by-function audit is in [docs/AUDIT_S3-3.0.md](docs/AUDIT_S3-3.0.md).
- Not tested on a real board yet at the time of release: the Wi-Fi / network parts can only be proven on hardware. Please report problems with the serial log (115200 baud).

---

## License

Copyright (C) 2026 Ramy Reda

EspHOLE is free software, released under the **GNU General Public License v3.0** (GPL-3.0-or-later). See [LICENSE](LICENSE) for the full text.

In plain words:
- You can use it, study it, change it and share it, including commercially.
- If you share it or a changed version (source or firmware `.bin`), you must also share the full source code under the same GPL-3.0 license, and keep the copyright and license notices.
- It comes with **no warranty**.

The blocklists the board downloads (HaGeZi, kboghdady, Perflyst, StevenBlack and others) belong to their own authors and keep their own licenses.
