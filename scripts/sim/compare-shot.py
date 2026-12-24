"""What did dom0's screenshots show? usage: PICTURE STRIDE SHOT.ppm...

PICTURE is raw BGRX rows of STRIDE bytes. The guest's console owns the
top of the screen, so a few rows may differ, but a row either matches exactly
or does not count. The pointer is the one cursor.c draws, over the picture.

With --second in place of both: do they show what cursor.c puts on a second
screen? (A hardware pointer is not in screenshots, a drawn one is.)

With --console: do both show dom0's console? It mirrors its text, in a few flat
colours; the guest's picture is noise and its second screen blank.
"""
import re
import sys

CURSOR_X, CURSOR_Y = 600, 400
if sys.argv[1] == "--console":
    corners = []
    for name in sys.argv[2:]:
        data = open(name, "rb").read()
        head = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
        w, shot = int(head[1]), data[head.end():]
        corners.append(b"".join(shot[y * w * 3:(y * w + 640) * 3] for y in range(480)))
    colours = [len({c[i:i + 3] for i in range(0, len(c), 3)}) for c in corners]
    same = corners[0] == corners[1]
    sys.exit(f"{'CONSOLE' if same and 1 < colours[0] < 64 else 'NOT THE CONSOLE'} same={same} colours={colours}")
if sys.argv[1] == "--second":
    for name in sys.argv[2:]:
        data = open(name, "rb").read()
        head = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
        if not head:
            continue
        w, h = int(head[1]), int(head[2])
        plain = b"\x00\x00\xff" * (w // 2) + b"\xff\x00\x00" * (w - w // 2)
        shot = data[head.end():]
        rows = [shot[y * w * 3:(y + 1) * w * 3] for y in range(h)]
        # A card without a hardware pointer has it drawn, at 200, 100.
        if all(row == plain or 100 <= y < 164 and row[:600] == plain[:600] and row[792:] == plain[792:] for y, row in enumerate(rows)):
            sys.exit(f"SECOND {w}x{h} ({name})")
    sys.exit("NOT THE SECOND SCREEN'S PICTURE")
picture = open(sys.argv[1], "rb").read()
stride = int(sys.argv[2])
best, pointer = (-1, "no screenshots"), None
for name in sys.argv[3:]:
    data = open(name, "rb").read()
    head = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    if not head:
        continue
    w, h = int(head[1]), int(head[2])
    shot = data[head.end():]
    same = under = 0
    for y in range(h):
        row = picture[y * stride:y * stride + w * 4]
        rgb = bytearray(w * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = row[2::4], row[1::4], row[0::4]
        seen = shot[y * w * 3:(y + 1) * w * 3]
        same += seen == rgb
        if CURSOR_Y <= y < CURSOR_Y + 64:
            rgb[CURSOR_X * 3:(CURSOR_X + 32) * 3] = b"\x00\xff\x00" * 32
            under += seen == rgb
    best = max(best, (same / h, f"{same} of {h} rows identical at {w}x{h} ({name})"))
    # Everything else must still be the picture: no trail where it was before.
    if under == 64 and (same + 64) / h > 0.9:
        pointer = name
print("MATCH" if best[0] > 0.9 else "NO MATCH", best[1])
print(f"POINTER ({pointer})" if pointer else "NO POINTER")
