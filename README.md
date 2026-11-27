# ESPHole for ESP32

![Schematic](ESPHole_schematic.png)

A small, network-wide DNS ad blocker that runs on an ESP32. Your devices send their DNS lookups to it, it answers known ad and tracker domains with `0.0.0.0` and sends every other lookup on to a normal DNS server (Cloudflare by default).

## Files

| File | Purpose |
|---|---|
| `esphole.ino` | Firmware (DNS engine, web dashboard, OLED, LEDs, button) |
| `config.h` | Your Wi-Fi, IP, upstream DNS, pins, admin password |
| `gen_blocklist.py` | Builds `data/blocklist.bin` from hosts or adblock lists |
| `ESPHole_schematic.svg / .png` | Wiring diagram and parts list |

## Wiring

| Part | Part pin | ESP32 pin |
|---|---|---|
| OLED SSD1306 | VCC / GND / SCL / SDA | 3V3 / GND / GPIO22 / GPIO21 |
| LED1 green (blocked) | anode via 330 Ω | GPIO25, cathode to GND |
| LED2 blue (Wi-Fi) | anode via 330 Ω | GPIO26, cathode to GND |
| SW1 pause button | one leg | GPIO27, other leg to GND |

The OLED, LEDs and button are all optional. With only the bare board, set `USE_OLED 0` and ESPHole still blocks ads.

## Setup

1. **Arduino IDE 2.x**: add the ESP32 board package (Boards Manager, search "esp32" by Espressif). Install the **Adafruit SSD1306** and **Adafruit GFX** libraries.
2. **Edit `config.h`**: set your Wi-Fi name and password, a free static IP (for example `192.168.1.53`), your router's gateway, and a new `WEB_PASS`.
3. **Board settings**: choose *ESP32 Dev Module*, set Partition Scheme to *Default 4MB with spiffs* (about 1.4 MB of storage) and Upload Speed to 921600.
4. **Flash** the sketch. On the Serial Monitor (115200 baud) you should see `[wifi] connected` and `[dns] ready`.
5. **Build the blocklist** on your PC:
   ```
   python3 gen_blocklist.py
   ```
   This downloads the StevenBlack hosts list, removes duplicates and writes `data/blocklist.bin` (about 600 KB for 150,000 domains).
6. **Upload the list**: open `http://esphole.local` (or the IP), choose `blocklist.bin`, press *Upload*, and log in with `WEB_USER` / `WEB_PASS`. You can also use the *LittleFS Upload* plugin for Arduino IDE to upload the `data/` folder.
7. **Point your DNS at ESPHole**: in the router's DHCP settings set *Primary DNS* = ESPHole's IP. Or set it on a single phone or laptop to test first.

## Capacity

| Board | Where the list is kept | Domains |
|---|---|---|
| ESP32-WROOM-32 (no PSRAM) | Small lists in RAM, larger lists searched in flash | up to about 150k (`--max`) |
| ESP32-WROVER / S3 with PSRAM | PSRAM, fastest | 300k+ (raise `--max`, use a larger partition) |

The dashboard shows which mode is in use ("RAM", "PSRAM" or "flash").

## Tips

- Keep your router's secondary DNS empty. If you add one, devices will skip ESPHole and ads will come back.
- If something you need is broken, use *test a domain* on the dashboard. Add the domain to `ALLOWLIST` in `config.h`, or rebuild the list with `--allow allow.txt`.
- The button or *Pause* on the dashboard turns blocking off for a moment without unplugging anything.
- You can use more lists: `python3 gen_blocklist.py -s <url1> -s <url2>`.
- This build answers plain DNS (UDP port 53) only. Devices or browsers set to "Secure DNS / DoH" will bypass it, so turn that off on them.

## License

MIT, see [LICENSE](LICENSE).
