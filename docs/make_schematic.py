#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda. EspHOLE: https://github.com/RamyRedaM/EspHOLE-using-ESP32-only
"""Generates docs/EspHOLE_S3_schematic.svg"""
W, H = 1500, 1180
o = []
A = o.append


def esc(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, t, size=13, anchor="start", weight="normal", fill="#111", italic=False):
    st = ' font-style="italic"' if italic else ""
    A(f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" font-weight="{weight}" fill="{fill}"{st}>{esc(t)}</text>')


def rect(x, y, w, h, fill="#fff", stroke="#222", sw=2, rx=6, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    A(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def line(pts, color="#1a237e", sw=2, dash=None, arrow=False):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    m = ' marker-end="url(#arr)"' if arrow else ""
    p = " ".join(f"{x},{y}" for x, y in pts)
    A(f'<polyline points="{p}" fill="none" stroke="{color}" stroke-width="{sw}"{d}{m}/>')


def dot(x, y, c="#1a237e"):
    A(f'<circle cx="{x}" cy="{y}" r="4" fill="{c}"/>')


def net(x, y, name, side="right", color="#b71c1c"):
    """Net label flag. side = which way the flag points from the wire end."""
    w = 8 * len(name) + 14
    if side == "right":
        A(f'<polygon points="{x},{y} {x+8},{y-10} {x+w},{y-10} {x+w},{y+10} {x+8},{y+10}" fill="#ffebee" stroke="{color}" stroke-width="1.5"/>')
        text(x + 12, y + 4, name, 12, weight="bold", fill=color)
    else:
        A(f'<polygon points="{x},{y} {x-8},{y-10} {x-w},{y-10} {x-w},{y+10} {x-8},{y+10}" fill="#ffebee" stroke="{color}" stroke-width="1.5"/>')
        text(x - 12, y + 4, name, 12, anchor="end", weight="bold", fill=color)


def gnd(x, y):
    line([(x, y), (x, y + 10)], "#333")
    A(f'<line x1="{x-10}" y1="{y+10}" x2="{x+10}" y2="{y+10}" stroke="#333" stroke-width="2"/>')
    A(f'<line x1="{x-6}" y1="{y+15}" x2="{x+6}" y2="{y+15}" stroke="#333" stroke-width="2"/>')
    A(f'<line x1="{x-2}" y1="{y+20}" x2="{x+2}" y2="{y+20}" stroke="#333" stroke-width="2"/>')


def diode(x, y, label):
    """Horizontal Schottky, anode left at x, cathode right at x+40."""
    A(f'<polygon points="{x+10},{y-9} {x+10},{y+9} {x+26},{y}" fill="#333"/>')
    A(f'<line x1="{x+27}" y1="{y-10}" x2="{x+27}" y2="{y+10}" stroke="#333" stroke-width="2.5"/>')
    line([(x, y), (x + 10, y)], "#333"); line([(x + 27, y), (x + 40, y)], "#333")
    text(x + 20, y - 14, label, 11, "middle", fill="#555")


def resistor(x, y, label, vertical=True):
    if vertical:
        rect(x - 6, y, 12, 30, "#fff", "#333", 2, 1)
        text(x + 12, y + 20, label, 11, fill="#555")
    else:
        rect(x, y - 6, 30, 12, "#fff", "#333", 2, 1)
        text(x + 15, y - 10, label, 11, "middle", fill="#555")


def pin(x, y, num, name, side):
    """IC pin stub. side='l' stub goes left from box edge x, 'r' goes right."""
    if side == "l":
        line([(x - 25, y), (x, y)], "#333")
        text(x + 6, y + 4, name, 12)
        text(x - 4, y - 4, num, 9, "end", fill="#888")
        return (x - 25, y)
    line([(x, y), (x + 25, y)], "#333")
    text(x - 6, y + 4, name, 12, "end")
    text(x + 4, y - 4, num, 9, fill="#888")
    return (x + 25, y)


A(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="DejaVu Sans, Arial, sans-serif">')
A('<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#333"/></marker></defs>')
rect(0, 0, W, H, "#ffffff", "#ffffff", 0, 0)
text(W / 2, 36, "EspHOLE S3 : zero-solder circuit schematic", 26, "middle", "bold")
text(W / 2, 60, "ESP32-S3 dev board (YD-ESP32-S3 / DevKitC-1 type), module ESP32-S3-WROOM-1 N8R2. Every part below is already on the board. You add only a USB-C cable.", 13, "middle", fill="#555")

# ======================================================= Panel A: board =====
rect(15, 75, W - 30, 700, "#fcfcfc", "#9e9e9e", 1.5, 10)
text(30, 100, "A.  On-board circuit (nothing to wire, nothing to solder)", 16, weight="bold")

# --- J1 USB-C "COM"
rect(40, 130, 150, 160, "#eceff1")
text(115, 152, "J1  USB-C \"COM\"", 13, "middle", "bold")
text(115, 168, "(next to CH343P)", 11, "middle", fill="#555")
j1v = pin(190, 190, "A4", "VBUS", "r")
j1p = pin(190, 215, "A6", "D+", "r")
j1m = pin(190, 240, "A7", "D-", "r")
j1g = pin(190, 270, "", "GND", "r")
text(50, 285, "CC1/CC2: 5.1k to GND", 10, fill="#777")
gnd(j1g[0], j1g[1])

# --- J2 USB-C "USB"
rect(40, 420, 150, 160, "#eceff1")
text(115, 442, "J2  USB-C \"USB\"", 13, "middle", "bold")
text(115, 458, "(native USB / JTAG)", 11, "middle", fill="#555")
j2v = pin(190, 480, "A4", "VBUS", "r")
j2m = pin(190, 505, "A7", "D-", "r")
j2p = pin(190, 530, "A6", "D+", "r")
j2g = pin(190, 560, "", "GND", "r")
text(50, 575, "CC1/CC2: 5.1k to GND", 10, fill="#777")
gnd(j2g[0], j2g[1])

# VBUS diodes into +5V
line([j1v, (230, 190)], "#333"); diode(230, 190, "D1 (S4)"); line([(270, 190), (290, 190)], "#333"); net(290, 190, "+5V")
line([j2v, (230, 480)], "#333"); diode(230, 480, "D2 (S4)"); line([(270, 480), (290, 480)], "#333"); net(290, 480, "+5V")
line([j2m, (290, 505)]); net(290, 505, "USB_D-")
line([j2p, (290, 530)]); net(290, 530, "USB_D+")

# --- U2 CH343P
rect(400, 165, 170, 150, "#e8f5e9")
text(485, 185, "U2  CH343P", 13, "middle", "bold")
text(485, 200, "USB to UART", 11, "middle", fill="#555")
u2p = pin(400, 215, "", "UD+", "l")
u2m = pin(400, 240, "", "UD-", "l")
u2v = pin(400, 270, "", "VDD5", "l")
u2g = pin(400, 295, "", "GND", "l")
line([j1p, u2p]); line([j1m, u2m])
line([u2v, (350, 270)], "#333"); net(350, 270, "+5V", "left")
gnd(u2g[0], u2g[1])
u2tx = pin(570, 215, "", "TXD", "r")
u2rx = pin(570, 240, "", "RXD", "r")
u2dtr = pin(570, 270, "", "DTR", "r")
u2rts = pin(570, 295, "", "RTS", "r")
line([u2tx, (620, 215)]); net(620, 215, "U0RXD")
line([u2rx, (620, 240)]); net(620, 240, "U0TXD")

# --- Auto-program transistors
rect(625, 262, 165, 70, "#fff3e0")
text(707, 282, "Q1, Q2  (J3Y / S8050)", 12, "middle", "bold")
text(707, 298, "auto-reset into download", 10, "middle", fill="#555")
text(707, 312, "mode when Arduino uploads", 10, "middle", fill="#555")
line([u2dtr, (625, 270)]); line([u2rts, (625, 295)])
line([(790, 280), (815, 280)]); net(815, 280, "EN")
line([(790, 315), (815, 315)]); net(815, 315, "GPIO0")

# --- Power: AMS1117
rect(380, 400, 280, 140, "#fffde7")
text(520, 420, "Power", 13, "middle", "bold")
text(392, 437, "C 22 uF in/out.  PWR LED + 1k on 3V3.", 10, fill="#555")
rect(470, 450, 110, 50, "#fff", "#333")
text(525, 472, "U3 AMS1117", 12, "middle", "bold")
text(525, 488, "-3.3 (LDO)", 11, "middle")
line([(430, 475), (470, 475)], "#333"); net(430, 475, "+5V", "left")
line([(580, 475), (600, 475)], "#333"); net(600, 475, "3V3")
line([(525, 500), (525, 507)], "#333"); gnd(525, 507)
text(392, 532, "IN-OUT pad: 5V pin", 10, fill="#555")
text(545, 532, "to +5V rail", 10, fill="#555")

# --- Buttons
rect(330, 565, 330, 195, "#f3e5f5")
text(495, 585, "Buttons", 13, "middle", "bold")
# BOOT
net(375, 625, "GPIO0", "left")
line([(375, 625), (430, 625)]); dot(430, 625)
line([(430, 625), (430, 655)], "#333")
A('<line x1="430" y1="655" x2="448" y2="675" stroke="#333" stroke-width="2.5"/>')
line([(430, 680), (430, 695)], "#333"); gnd(430, 695)
text(455, 668, "SW1 BOOT", 12, weight="bold")
line([(430, 625), (430, 605)], "#333"); resistor(430, 590 - 15, "")
text(395, 602, "10k", 10, "end", fill="#555")
text(340, 735, "BOOT: short press = pause, hold 5 s = forget Wi-Fi", 10, fill="#6a1b9a")
# RST
net(560, 625, "EN", "left")
line([(560, 625), (600, 625)]); dot(600, 625)
line([(600, 625), (600, 655)], "#333")
A('<line x1="600" y1="655" x2="618" y2="675" stroke="#333" stroke-width="2.5"/>')
line([(600, 680), (600, 695)], "#333"); gnd(600, 695)
text(625, 668, "SW2", 12, weight="bold")
text(625, 684, "RST", 12, weight="bold")
text(340, 752, "Both pulled up to 3V3; pressing connects to GND.", 10, fill="#555")

# --- RGB LED
rect(685, 565, 220, 195, "#e1f5fe")
text(795, 585, "Status LED", 13, "middle", "bold")
net(770, 640, "GPIO48", "left")
line([(770, 640), (785, 640)])
rect(785, 630, 30, 20, "#fff", "#333", 1.5, 3)
text(800, 625, "RGB", 10, "middle", fill="#555")
text(800, 664, "jumper", 10, "middle", fill="#555")
line([(815, 640), (828, 640)])
rect(828, 610, 70, 70, "#fff", "#333")
text(863, 632, "LED1", 12, "middle", "bold")
text(863, 648, "WS2812", 11, "middle")
text(863, 664, "DIN", 10, "middle", fill="#777")
line([(863, 680), (863, 695)], "#333"); gnd(863, 695)
text(700, 742, "If it never lights: bridge the", 10, fill="#555")
text(700, 755, "tiny \"RGB\" pad (optional).", 10, fill="#555")

# --- U1 module
rect(1010, 120, 450, 520, "#e3f2fd", "#0d47a1", 2.5, 8)
text(1235, 145, "U1  ESP32-S3-WROOM-1-N8R2", 16, "middle", "bold", "#0d47a1")
pins = [(160 + 40 * i) for i in range(10)]
names = [("2", "3V3", "3V3", "left"), ("3", "EN", "EN", "left"), ("27", "IO0 (BOOT)", "GPIO0", "left"),
         ("37", "TXD0 / IO43", "U0TXD", "left"), ("36", "RXD0 / IO44", "U0RXD", "left"),
         ("13", "IO19 / USB D-", "USB_D-", "left"), ("14", "IO20 / USB D+", "USB_D+", "left"),
         ("16", "IO48", "GPIO48", "left"), ("1", "GND", None, "left")]
for (num, nm, netname, _), y in zip(names, pins):
    p = pin(1010, y + 20, num, nm, "l")
    if netname:
        line([p, (p[0] - 20, p[1])])
        net(p[0] - 20, p[1], netname, "left")
    else:
        gnd(p[0], p[1])
# inside
rect(1180, 200, 255, 220, "#ffffff", "#90a4ae", 1.5, 6)
text(1307, 222, "inside the metal can", 12, "middle", "bold", "#455a64")
lines = ["ESP32-S3R2 chip, QFN56, rev v0.2",
         "2 x Xtensa LX7 @ 240 MHz + LP core",
         "2 MB PSRAM in chip package (3.3 V)",
         "8 MB QSPI flash",
         "40 MHz crystal",
         "Wi-Fi 2.4 GHz b/g/n + Bluetooth LE 5",
         "PCB antenna (keep it clear of metal)"]
for i, t in enumerate(lines):
    text(1192, 248 + 22 * i, "- " + t, 12)
rect(1180, 440, 255, 100, "#ffebee", "#e57373", 1.5, 6, "5 4")
text(1307, 462, "Header pins J3 / J4 (2 x 22)", 12, "middle", "bold", "#c62828")
text(1307, 482, "GPIO 1-18, 21, 35-42, 45-47, 5V, 3V3", 11, "middle")
text(1307, 502, "ALL NOT CONNECTED", 13, "middle", "bold", "#c62828")
text(1307, 522, "(no wires, no breadboard, no solder)", 11, "middle")
text(1235, 570, "Used by EspHOLE: Wi-Fi, PSRAM (blocklist), flash", 12, "middle", fill="#0d47a1")
text(1235, 588, "(LittleFS copy of the list + saved Wi-Fi), GPIO48 LED,", 12, "middle", fill="#0d47a1")
text(1235, 606, "GPIO0 button, UART0 for the serial log.", 12, "middle", fill="#0d47a1")
text(1235, 628, "Your board: ESP32-S3 (QFN56) v0.2, 2 MB PSRAM AP_3v3, 8 MB flash, 40 MHz", 11, "middle", fill="#555", italic=True)
text(W - 30, 100, "Red flags are net labels: flags with the same name are the same copper track.", 11, "end", fill="#555", italic=True)

# ===================================================== Panel B: system =====
rect(15, 790, W - 30, 375, "#fcfcfc", "#9e9e9e", 1.5, 10)
text(30, 815, "B.  How you connect it", 16, weight="bold")

rect(40, 840, 230, 120, "#f3f3f3", "#888", 2, 10, "6 4")
text(155, 868, "1. PC (one time only)", 14, "middle", "bold")
text(155, 892, "Chrome / Edge web flasher", 12, "middle")
text(155, 910, "or Arduino IDE", 12, "middle")
text(155, 935, "flashes the firmware", 11, "middle", fill="#666")

rect(40, 1000, 230, 110, "#fff8e1", "#f9a825", 2, 10)
text(155, 1028, "2. USB charger 5 V, 1 A+", 14, "middle", "bold")
text(155, 1052, "(or router / TV USB port)", 12, "middle")
text(155, 1074, "powers it 24/7", 11, "middle", fill="#666")

rect(390, 900, 260, 150, "#1b1b1b", "#000", 2, 12)
text(520, 930, "ESP32-S3 board", 15, "middle", "bold", "#fff")
rect(410, 945, 105, 34, "#9e9e9e", "#ddd", 1, 6); text(462, 967, "COM port", 12, "middle", "bold")
rect(525, 945, 105, 34, "#9e9e9e", "#ddd", 1, 6); text(577, 967, "USB port", 12, "middle", "bold")
A('<circle cx="440" cy="1010" r="10" fill="#43a047" stroke="#fff"/>')
text(458, 1015, "RGB status LED", 12, fill="#fff")
text(520, 1038, "nothing on the pins", 11, "middle", fill="#ff8a80")
line([(270, 900), (300, 900), (300, 962), (408, 962)], "#555", 3, "7 5", True)
text(305, 893, "USB-C data cable", 11, fill="#555")
line([(270, 1055), (330, 1055), (330, 972), (408, 972)], "#333", 3, None, True)
text(520, 1098, "Either USB-C port powers the board. Use COM for flashing.", 11, "middle", fill="#555")

rect(760, 835, 250, 130, "#e0f7fa", "#00838f", 2, 10)
text(885, 862, "3. Phone (setup, once)", 14, "middle", "bold")
text(885, 886, "joins Wi-Fi  EspHOLE-Setup", 12, "middle")
text(885, 904, "password  esphole123", 12, "middle")
text(885, 922, "page opens at 192.168.4.1", 12, "middle")
text(885, 944, "pick home Wi-Fi + fixed IP", 11, "middle", fill="#666")
line([(655, 920), (755, 890)], "#00838f", 2.5, "4 5", True)
text(690, 885, "setup Wi-Fi", 11, fill="#00838f")

rect(760, 1000, 250, 130, "#e3f2fd", "#1565c0", 2, 10)
text(885, 1027, "4. Home router", 14, "middle", "bold")
text(885, 1051, "LAN / DHCP settings:", 12, "middle")
text(885, 1071, "DNS server = EspHOLE IP", 12, "middle", "bold")
text(885, 1091, "(e.g. 192.168.1.53)", 12, "middle")
text(885, 1113, "2.4 GHz Wi-Fi needed", 11, "middle", fill="#666")
line([(655, 1010), (755, 1050)], "#1565c0", 2.5, "4 5", True)
text(665, 1050, "home Wi-Fi", 11, fill="#1565c0")

rect(1110, 835, 340, 130, "#e8f5e9", "#2e7d32", 2, 10)
text(1280, 862, "5. Phones, PCs, TVs", 14, "middle", "bold")
text(1280, 886, "ask EspHOLE for every website name", 12, "middle")
text(1280, 906, "ads and trackers -> 0.0.0.0 (blocked)", 12, "middle")
text(1280, 926, "everything else -> 1.1.1.1 / 9.9.9.9", 12, "middle")
text(1280, 948, "dashboard: http://esphole.local", 12, "middle", "bold")
line([(1010, 1060), (1060, 1060), (1060, 900), (1105, 900)], "#2e7d32", 2.5, None, True)

rect(1110, 990, 340, 160, "#fafafa", "#bbb", 1.5, 10)
text(1125, 1013, "RGB LED", 13, weight="bold")
legend = [("#00acc1", "cyan, slow blink: setup mode"), ("#1e88e5", "blue blinking: joining Wi-Fi"),
          ("#bdbdbd", "white blinking: downloading list"), ("#ab47bc", "purple blinking: no list yet"),
          ("#43a047", "green: blocking"), ("#fb8c00", "amber: paused"), ("#e53935", "red flash: ad blocked")]
for i, (c, t) in enumerate(legend):
    yy = 1033 + 17 * i
    A(f'<circle cx="{1132}" cy="{yy - 4}" r="6" fill="{c}"/>')
    text(1145, yy, t, 11)
A('</svg>')
open("/home/claude/EspHOLE-S3/docs/EspHOLE_S3_schematic.svg", "w").write("\n".join(o))
print("ok")
