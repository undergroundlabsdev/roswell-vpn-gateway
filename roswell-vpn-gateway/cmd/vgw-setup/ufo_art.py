#!/usr/bin/env python3
"""Draws the flying saucer of the product's logo (internal/web/assets/
brand-logo.svg) as ANSI art for the setup wizard's welcome and the
console's login screen, and as an image for GRUB and the install disc's
boot menu: its shapes,
tilted, sampled onto the grid of character cells, each cell a space with a
background colour, in the eight colours every console has. No glyph beyond
the space is needed: the Linux console's font may have no block characters
(the half blocks show as diamonds there). Writes ufo_art.go beside it;
also writes packaging/roswell.issue (the login screen's) and
packaging/roswell-ufo.png (640 by 480); prints a preview.

    python3 -I cmd/vgw-setup/ufo_art.py
"""
import math
import os
import struct
import zlib

TILT = -16  # degrees; the logo has -14, a little more reads better this small
LINES = 8   # character lines, one pixel each; a cell is twice as tall as wide
SS = 4      # samples per pixel side

# The logo's saucer, in its own coordinates, drawn in this order.
# Colours: ANSI numbers (1 red, 4 blue, 6 cyan, 7 white).
def shapes():
    out = []
    out.append(("line", (128, 99, 128, 84), 5.0, 7))          # antenna
    out.append(("circle", (128, 80, 5.5), None, 1))           # its ball
    out.append(("ellipse", (128, 114, 25, 19), None, 6))      # dome
    out.append(("ellipse", (128, 129, 60, 15), None, 4))      # hull, rim
    out.append(("ellipse", (128, 125, 60, 11), None, 7))      # hull, top
    out.append(("ellipse", (128, 141, 25, 6), None, 4))       # underside
    for x, y in ((92, 131), (110, 135), (128, 136), (146, 135), (164, 131)):
        out.append(("circle", (x, y, 4.4), None, 1))          # lights, on top
    return out

def inside(kind, g, w, x, y):
    if kind == "ellipse":
        cx, cy, rx, ry = g
        return ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1
    if kind == "circle":
        cx, cy, r = g
        return (x - cx) ** 2 + (y - cy) ** 2 <= r * r
    x1, y1, x2, y2 = g
    if not (min(y1, y2) - w <= y <= max(y1, y2) + w):
        return False
    return abs(x - x1) <= w / 2

def colour_at(x, y):
    c = 0
    for kind, g, w, col in shapes():
        if inside(kind, g, w, x, y):
            c = col
    return c

def render(lines=None, aspect=2):
    lines = lines or LINES
    t = math.radians(TILT)
    cx, cy = 128, 120
    # The tilted picture's extent, to fit LINES*2 pixels high.
    pts = []
    for kind, g, w, col in shapes():
        if kind == "ellipse":
            ex, ey, rx, ry = g
            pts += [(ex + rx * math.cos(a / 20), ey + ry * math.sin(a / 20)) for a in range(126)]
        elif kind == "circle":
            ex, ey, r = g
            pts += [(ex + r * math.cos(a / 10), ey + r * math.sin(a / 10)) for a in range(63)]
        else:
            pts += [(g[0], g[1]), (g[2], g[3])]
    rot = [(cx + (x - cx) * math.cos(t) - (y - cy) * math.sin(t), cy + (x - cx) * math.sin(t) + (y - cy) * math.cos(t)) for x, y in pts]
    minx, maxx = min(p[0] for p in rot), max(p[0] for p in rot)
    miny, maxy = min(p[1] for p in rot), max(p[1] for p in rot)
    h = lines
    s = (h - 0.25) / (maxy - miny)
    sx_ = aspect * s  # cells across per cell down: square on screen
    wpx = int(math.ceil((maxx - minx) * sx_)) + 1
    grid = []
    for py in range(h):
        row = []
        for px in range(wpx):
            votes = {}
            for sy in range(SS):
                for sx in range(SS):
                    X = minx + (px + (sx + 0.5) / SS) / sx_
                    Y = miny + (py + (sy + 0.5) / SS) / s
                    # Back to the logo's own coordinates.
                    x = cx + (X - cx) * math.cos(-t) - (Y - cy) * math.sin(-t)
                    y = cy + (X - cx) * math.sin(-t) + (Y - cy) * math.cos(-t)
                    c = colour_at(x, y)
                    votes[c] = votes.get(c, 0) + 1
            c = max(votes, key=lambda k: (votes[k], k != 0))
            if votes.get(c, 0) * 3 < SS * SS:  # under a third covered: empty
                c = 0
            row.append(c)
        grid.append(row)
    return grid

NAMES = {1: "tui.Red", 4: "tui.Blue", 6: "tui.Cyan", 7: "tui.White"}

def cells(grid):
    """Each line: runs of spaces with one background colour."""
    lines = []
    for row in grid:
        runs = []
        for c in row:
            if runs and runs[-1][2] == c:
                runs[-1][0] += " "
            else:
                runs.append([" ", 0, c])
        while runs and runs[-1][2] == 0:
            runs.pop()
        lines.append(runs)
    return lines

def style(fg, bg):
    parts = []
    if fg:
        parts.append(NAMES[fg])
    if bg:
        parts.append("tui.Background(" + NAMES[bg] + ")")
    return "|".join(parts) if parts else "tui.Plain"

# The logo's own colours, for the image.
RGB = {1: (0xe4, 0x57, 0x2e), 4: (0x5d, 0x6b, 0x7d), 6: (0x3f, 0x9c, 0x97), 7: (0xc9, 0xd2, 0xdc)}
SKY = (0x0b, 0x12, 0x30)

def png(path, width, height, place):
    """A 640 by 480 picture: the night sky, the saucer drawn at full
    resolution where place says (left, top, height in pixels)."""
    left, top, high = place
    grid = render(high, 1)
    rows = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            c = 0
            gy, gx = y - top, x - left
            if 0 <= gy < len(grid) and 0 <= gx < len(grid[gy]):
                c = grid[gy][gx]
            row += bytes(RGB.get(c, SKY))
        rows.append(b"\x00" + bytes(row))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    data = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(data)

def issue(path, lines):
    """The console's login screen: the picture in coloured cells, then a
    line for the gateway (agetty puts the host name for \\n and the
    console for \\l)."""
    out = [""]
    for runs in lines:
        l = "  "
        for text, fg, bg in runs:
            l += ("\x1b[0;4%dm" % bg if bg else "\x1b[0m") + text
        out.append(l + "\x1b[0m")
    out += ["", "  \x1b[1mRoswell VPN Gateway\x1b[0m  \\n  (\\l)",
            "  Log in as admin. To do tasks of the system, use sudo.", "", ""]
    with open(path, "w") as f:
        f.write("\n".join(out))

def main():
    grid = render()
    lines = cells(grid)
    for runs in lines:
        out = ""
        for text, fg, bg in runs:
            code = "\x1b[0" + (";3%d" % fg if fg else "") + (";4%d" % bg if bg else "") + "m"
            out += code + text
        print(out + "\x1b[0m")
    go = ["// Code generated by ufo_art.py; DO NOT EDIT.", "", "package main", "",
          'import "roswell-vpn-gateway/internal/tui"', "",
          "// ufoArt is the logo's flying saucer, tilted, in coloured cells (ufo_art.py).",
          "var ufoArt = []tui.Line{"]
    for runs in lines:
        segs = ", ".join("{Text: %s, Style: %s}" % ('"' + t + '"', style(fg, bg)) for t, fg, bg in runs)
        go.append("\t{" + segs + "},")
    go.append("}")
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ufo_art.go")
    with open(path, "w") as f:
        f.write("\n".join(go) + "\n")
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    issue(os.path.join(root, "packaging", "roswell.issue"), lines)
    # Right of the menus of the boot loader and the install disc.
    png(os.path.join(root, "packaging", "roswell-ufo.png"), 640, 480, (430, 150, 120))

main()
