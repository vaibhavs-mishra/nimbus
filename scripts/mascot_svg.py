#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render the Nimbus mascot as static pixel-art SVGs (stdlib only, deterministic).

The geometry is a direct port of `tui/src/mascot.rs` (34x22 canvas, three body circles plus a base
rectangle, a white-to-sky vertical gradient, per-pose eyes, mouth and decorations) at animation frame 0,
except the sleepy pose, which is drawn at the frame where both z marks show. Arithmetic is done in f32
like the Rust source so the colours match the TUI exactly.

The favicon crop is also the report.html mascot (`src/nimbus/web/nimbus.svg`, embedded once as a data URI).

Usage: python scripts/mascot_svg.py [--out website/pages/assets/img] [--web src/nimbus/web/nimbus.svg]
"""

from __future__ import annotations

import argparse
import math
import struct
from pathlib import Path

W, H = 34, 22
CIRCLES = ((10.0, 12.0, 6.2), (17.0, 8.0, 8.0), (24.0, 12.0, 6.2))
TOP = (255, 255, 255)
BOTTOM = (150, 190, 250)
NAVY = (30, 41, 82)
BLUSH = (255, 150, 175)
DROP = (70, 130, 255)
SPARK = (255, 224, 102)
VIOLET = (200, 150, 255)
BOB = (0, 0, 1, 1, 1, 0, -1, -1)

E_NORMAL = ((13, 11), (14, 11), (13, 12), (14, 12), (20, 11), (21, 11), (20, 12), (21, 12))
E_BLINK = ((13, 12), (14, 12), (20, 12), (21, 12))
E_HAPPY = ((12, 12), (13, 11), (14, 11), (15, 12), (19, 12), (20, 11), (21, 11), (22, 12))
E_UP = ((13, 10), (14, 10), (13, 11), (14, 11), (20, 10), (21, 10), (20, 11), (21, 11))
M_SMILE = ((15, 14), (16, 15), (17, 15), (18, 15), (19, 14))
M_WIDE = ((14, 14), (15, 15), (16, 15), (17, 15), (18, 15), (19, 15), (20, 14))
M_FROWN = ((15, 15), (16, 14), (17, 14), (18, 14), (19, 15))
M_SMALL = ((16, 15), (17, 15), (18, 15))
M_O = ((17, 14), (17, 15))
CHEEKS = ((10, 14), (11, 14), (23, 14), (24, 14))
SWEAT = ((27, 8), (27, 9))
SPARKLES = ((3, 3), (31, 5), (29, 19))

POSES = ("normal", "happy", "worried", "sleepy", "thinking")
FRAME = {"sleepy": 20}

Rgb = tuple[int, int, int]
Grid = list[list[Rgb | None]]


def f32(value: float) -> float:
    return struct.unpack("f", struct.pack("f", value))[0]


def round_away(value: float) -> int:
    """Rust `f32::round`: halves round away from zero."""
    return math.floor(value + 0.5) if value >= 0 else -math.floor(-value + 0.5)


def lerp(start: Rgb, end: Rgb, t: float) -> Rgb:
    t = min(max(f32(t), 0.0), 1.0)

    def mix(a: int, b: int) -> int:
        return round_away(f32(a + f32(f32(b - a) * t)))

    return (mix(start[0], end[0]), mix(start[1], end[1]), mix(start[2], end[2]))


def inside(x: int, y: int) -> bool:
    px, py = x + 0.5, y + 0.5
    if any(f32((px - cx) ** 2 + (py - cy) ** 2) <= f32(r * r) for cx, cy, r in CIRCLES):
        return True
    return 10.0 <= px <= 24.0 and 12.0 <= py <= 17.5


def put(grid: Grid, x: int, y: int, rgb: Rgb) -> None:
    if 0 <= x < W and 0 <= y < H:
        grid[y][x] = rgb


def build(pose: str, frame: int) -> Grid:
    grid: Grid = [[None] * W for _ in range(H)]
    shift = 2 + BOB[frame // 4 % 8]
    for y in range(18):
        colour = lerp(TOP, BOTTOM, f32(y / 17.0))
        for x in range(W):
            if inside(x, y):
                put(grid, x, y + shift, colour)

    def face(pixels: tuple[tuple[int, int], ...], rgb: Rgb) -> None:
        for x, y in pixels:
            put(grid, x, y + shift, rgb)

    blink = pose in ("normal", "happy") and frame % 48 >= 46
    if pose in ("normal", "worried") and not blink:
        eyes = E_NORMAL
    elif pose == "happy" and not blink:
        eyes = E_HAPPY
    elif pose == "thinking":
        eyes = E_UP
    else:
        eyes = E_BLINK
    mouth = {"normal": M_SMILE, "happy": M_WIDE, "worried": M_FROWN, "sleepy": M_SMALL, "thinking": M_O}[pose]
    if pose in ("normal", "happy", "sleepy"):
        face(CHEEKS, BLUSH)
    if pose == "worried":
        face(SWEAT, DROP)
    face(eyes, NAVY)
    face(mouth, NAVY)
    if pose == "happy":
        for i, (x, y) in enumerate(SPARKLES):
            if (frame // 5 + i) % 3 in (1, 2):
                put(grid, x, y, SPARK)
    if pose == "thinking":
        a = f32(frame * 0.35)
        put(grid, round_away(17.0 + 15.0 * math.cos(a)), round_away(11.0 + 10.0 * math.sin(a)), SPARK)
    return grid


def overlay(pose: str, frame: int) -> list[tuple[int, int, str]]:
    """Sleepy z marks, in terminal cells (x, row); one row is two pixels."""
    if pose != "sleepy":
        return []
    phase = frame // 10 % 3
    marks = []
    if phase >= 1:
        marks.append((29, 1, "z"))
    if phase == 2:
        marks.append((31, 0, "Z"))
    return marks


def hexcolour(rgb: Rgb) -> str:
    return "#{:02X}{:02X}{:02X}".format(*rgb)


def rects(grid: Grid) -> list[str]:
    out = []
    for y, row in enumerate(grid):
        x = 0
        while x < W:
            colour = row[x]
            if colour is None:
                x += 1
                continue
            start = x
            while x < W and row[x] == colour:
                x += 1
            out.append(f'<rect x="{start}" y="{y}" width="{x - start}" height="1" fill="{hexcolour(colour)}"/>')
    return out


def svg(pose: str, view_box: str) -> str:
    frame = FRAME.get(pose, 0)
    grid = build(pose, frame)
    body = rects(grid)
    for x, row, char in overlay(pose, frame):
        body.append(
            f'<text x="{x}" y="{2 * row + 2}" font-family="monospace" font-size="2.4" '
            f'fill="{hexcolour(VIOLET)}">{char}</text>'
        )
    lines = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view_box}" shape-rendering="crispEdges" '
            f'role="img" aria-label="Nimbus, {pose}">'
        ),
        *(f"  {item}" for item in body),
        "</svg>",
    ]
    return "\n".join(lines) + "\n"


def favicon_box() -> str:
    grid = build("normal", 0)
    xs = [x for row in grid for x, cell in enumerate(row) if cell is not None]
    ys = [y for y, row in enumerate(grid) for cell in row if cell is not None]
    x0, x1, y0, y1 = min(xs), max(xs) + 1, min(ys), max(ys) + 1
    side = max(x1 - x0, y1 - y0)
    left = x0 - (side - (x1 - x0)) // 2
    top = y0 - (side - (y1 - y0)) // 2
    return f"{left} {top} {side} {side}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=Path("website/pages/assets/img"))
    parser.add_argument("--web", type=Path, default=Path("src/nimbus/web/nimbus.svg"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for pose in POSES:
        (args.out / f"nimbus-{pose}.svg").write_text(svg(pose, f"0 0 {W} {H}"), encoding="utf-8")
    mascot = svg("normal", favicon_box())
    (args.out / "favicon.svg").write_text(mascot, encoding="utf-8")
    args.web.write_text(mascot, encoding="utf-8")


if __name__ == "__main__":
    main()
