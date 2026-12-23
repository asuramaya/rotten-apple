#!/usr/bin/env python3
"""make FILE: three seconds, 440 Hz left and 880 Hz right.
check FILES: how often is that in these recordings, whole and unbroken?"""
import array
import math
import sys
import wave

RATE, SECONDS = 48000, 3
BLOCK = RATE // 20  # 22 and 44 whole waves


def level(x, hz):
    """How much of x is this frequency, 0 to 1."""
    power = sum(v * v for v in x) / len(x)
    if power < 1000:
        return 0
    c = sum(v * math.cos(2 * math.pi * hz * i / RATE) for i, v in enumerate(x))
    s = sum(v * math.sin(2 * math.pi * hz * i / RATE) for i, v in enumerate(x))
    return 2 * (c * c + s * s) / len(x) ** 2 / power


if sys.argv[1] == "make":
    a = array.array("h")
    for i in range(RATE * SECONDS):
        a.extend(int(12000 * math.sin(2 * math.pi * f * i / RATE)) for f in (440, 880))
    with wave.open(sys.argv[2], "wb") as w:
        w.setparams((2, 2, RATE, 0, "NONE", ""))
        w.writeframes(a.tobytes())
    sys.exit()

whole = heard = 0
for name in sys.argv[2:]:
    data = open(name, "rb").read()
    if data[:4] == b"RIFF":  # not `wave`: cut short, it has no length there
        data = data[44:]
    a = array.array("h", data[:len(data) // 4 * 4])
    good = [level(a[i * 2:(i + BLOCK) * 2:2], 440) > 0.95 and level(a[i * 2 + 1:(i + BLOCK) * 2:2], 880) > 0.95
            for i in range(0, len(a) // 2 - BLOCK, BLOCK)]
    runs = [len(r) * BLOCK / RATE for r in "".join("#" if g else "." for g in good).split(".") if r]
    print(f"{name}: {len(a) / 2 / RATE:.1f} s; tone, in seconds: {[round(r, 2) for r in runs]}")
    whole += sum(r > SECONDS - 0.15 for r in runs)
    heard += sum(runs)
print(f"TONES {whole}")
if heard > 1:
    print(f"HEARD {heard:.1f} s of it")
