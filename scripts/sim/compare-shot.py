"""What did dom0's screenshots show? usage: PICTURE SHOT.ppm...

PICTURE is raw BGRX rows as wide as the screen. The guest's console owns the
top of the screen, so a few rows may differ, but a row either matches exactly
or does not count. The pointer is the one cursor.c draws, over the picture.
"""
import re
import sys

CURSOR_X, CURSOR_Y = 600, 400
picture = open(sys.argv[1], "rb").read()
best, pointer = (-1, "no screenshots"), None
for name in sys.argv[2:]:
    data = open(name, "rb").read()
    head = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    if not head:
        continue
    w, h = int(head[1]), int(head[2])
    shot = data[head.end():]
    same = under = 0
    for y in range(h):
        row = picture[y * w * 4:(y + 1) * w * 4]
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
