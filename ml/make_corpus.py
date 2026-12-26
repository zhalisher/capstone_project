"""Make a small synthetic folder of office files for a first model.

The research data set is NapierOne (Davies et al., 2022). It is large, so this
script makes a small stand-in with the same kinds of files: text, CSV, office
documents (ZIP containers), PDF, JPEG and PNG photos and ZIP archives. Photos
and archives look random, which is what makes detection hard.

Usage: python ml/make_corpus.py OUT_FOLDER [--seed 1]
For the real evaluation, run `vbtool dataset` on a NapierOne subset instead.
"""
import argparse
import io
import os
import random
import zipfile
import zlib

from PIL import Image

WORDS = ("invoice contract client payment report salary office meeting plan budget order "
         "delivery tax quarter account bank supplier project deadline review sales total amount "
         "договор счет оплата отчет клиент шарт есеп төлем келісім").split()


def text(rnd, n):
    return " ".join(rnd.choice(WORDS) for _ in range(n)) + ".\n"


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def office(rnd, kind):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        body = "".join(f"<p>{text(rnd, rnd.randint(10, 60))}</p>" for _ in range(rnd.randint(20, 300)))
        name = "word/document.xml" if kind == "docx" else "xl/worksheets/sheet1.xml"
        z.writestr(name, f'<?xml version="1.0"?><doc>{body}</doc>')
    return buf.getvalue()


def pdf(rnd):
    stream = zlib.compress(text(rnd, rnd.randint(300, 3000)).encode())
    return (b"%PDF-1.7\n1 0 obj<</Length " + str(len(stream)).encode() + b"/Filter/FlateDecode>>stream\n"
            + stream + b"\nendstream endobj\ntrailer<<>>\n%%EOF\n")


def photo(rnd, fmt, w, h):
    img = Image.new("RGB", (w, h))
    px = img.load()
    a, b, c = rnd.random(), rnd.random(), rnd.random()
    for y in range(h):
        for x in range(w):
            px[x, y] = (int(255 * ((x * a + y * b) % 1)), int(255 * ((x * c) % 1)), rnd.randint(0, 255))
    out = io.BytesIO()
    img.save(out, format=fmt, quality=88) if fmt == "JPEG" else img.save(out, format=fmt)
    return out.getvalue()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args()
    rnd = random.Random(args.seed)
    o = args.out
    for i in range(50):
        write(f"{o}/docs/note-{i:03d}.txt", text(rnd, rnd.randint(200, 20000)).encode())
    for i in range(15):
        rows = "\n".join(",".join(str(rnd.randint(0, 99999)) for _ in range(8)) for _ in range(rnd.randint(50, 3000)))
        write(f"{o}/finance/table-{i:03d}.csv", ("date,client,amount,tax,total,account,order,item\n" + rows).encode())
    write(f"{o}/finance/ledger-2026.csv", "\n".join(text(rnd, 12) for _ in range(40000)).encode())
    for i in range(12):
        write(f"{o}/contracts/contract-{i:03d}.docx", office(rnd, "docx"))
    for i in range(6):
        write(f"{o}/finance/report-{i:03d}.xlsx", office(rnd, "xlsx"))
    for i in range(8):
        write(f"{o}/scans/scan-{i:03d}.pdf", pdf(rnd))
    for i in range(10):
        write(f"{o}/photos/office-{i:03d}.jpg", photo(rnd, "JPEG", rnd.randint(300, 900), rnd.randint(200, 700)))
    write(f"{o}/photos/team-large.jpg", photo(rnd, "JPEG", 1600, 1200))
    for i in range(5):
        write(f"{o}/design/logo-{i:03d}.png", photo(rnd, "PNG", rnd.randint(100, 300), rnd.randint(100, 300)))
    for i in range(3):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for j in range(5):
                z.writestr(f"old-{j}.txt", text(rnd, rnd.randint(500, 5000)))
        write(f"{o}/archive/old-{i:03d}.zip", buf.getvalue())
    n = sum(len(f) for _, _, f in os.walk(o))
    print(f"wrote {n} files to {o}")


if __name__ == "__main__":
    main()
