"""Make what a recording needs, in tests/record/out:

- files/: the files that are uploaded (images below and above the body limit,
  a PDF, a text file with a name other than ASCII, a WAV, a CSV for aliases);
- default.vcl: the one of example/volto, with the recorder in plone_proxies.
"""
import math
import os
import struct
import wave
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
FILES = os.path.join(OUT, "files")
os.makedirs(FILES, exist_ok=True)


def png(name, w, h, noise=False):
    """A PNG; with noise, uncompressed, so its size is about w * h * 3."""
    rows = b"".join(
        b"\x00" + (os.urandom(w * 3) if noise else bytes((x * 7 + y * 3) % 256 for x in range(w * 3)))
        for y in range(h))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    with open(os.path.join(FILES, name), "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n"
                + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(rows, 0 if noise else 9))
                + chunk(b"IEND", b""))


png("small.png", 64, 48)
png("portrait.png", 80, 80)
png("logo.png", 120, 40)
# Volto sends files in base64, a third bigger: 6.9 MB fits in the 10 MB
# limit of the example, 8.5 MB doesn't.
png("near-limit.png", 1520, 1520, noise=True)
png("over-limit.png", 1680, 1680, noise=True)

with open(os.path.join(FILES, "report.pdf"), "wb") as f:
    f.write(b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj "
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj "
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
            b"trailer<</Root 1 0 R>>\n%%EOF\n")
with open(os.path.join(FILES, "notes é.txt"), "w", encoding="utf-8") as f:
    f.write('Tekst met é, ü, 中文 and "quotes".\n')
with open(os.path.join(FILES, "aliases.csv"), "w", encoding="utf-8") as f:
    f.write("/old-page,/uploads\n/oude pagina é,/recorded-page\n")
w = wave.open(os.path.join(FILES, "sound.wav"), "wb")
w.setnchannels(1)
w.setsampwidth(2)
w.setframerate(8000)
w.writeframes(b"".join(struct.pack("<h", int(8000 * math.sin(i / 8))) for i in range(8000 * 3)))
w.close()

# An empty recording: the recorder and drive.js append.  Screenshots of
# failed steps are of the last run only.
for log in ("requests.jsonl", "steps.jsonl"):
    open(os.path.join(OUT, log), "w").close()
for name in os.listdir(OUT):
    if name.startswith("fail-") and name.endswith(".png"):
        os.remove(os.path.join(OUT, name))

vcl = open(os.path.join(HERE, "..", "..", "example", "volto", "default.vcl")).read()
traefik = '    "172.31.231.10";\n'
assert vcl.count(traefik) == 1, "plone_proxies of example/volto/default.vcl changed"
vcl = vcl.replace(traefik, traefik + '    # The recorder (tests/record/override.yml).\n    "172.31.231.12";\n')
open(os.path.join(OUT, "default.vcl"), "w").write(vcl)
