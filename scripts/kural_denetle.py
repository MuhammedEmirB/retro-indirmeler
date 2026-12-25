"""İmzalamadan önce kural paketini denetler; uygunsuzsa çıkış koduyla durur (imza atılmaz).

Kullanım: python scripts/kural_denetle.py <RetroShield-Kurallar-y.a.g.rsk> [<önceki paket .rsk>]

Denetimler:
- paket adı ile içindeki sürüm uyuşuyor; sürümün günü (3. parça: gün*100+sıra) bugünden (UTC)
  en fazla 1 gün farklı;
- kural sayısı (metindeki kural tanımları sayılır, başlığa güvenilmez) en az MIN_RULES;
- önceki paket varsa: sürüm öncekinden küçük değil, kural sayısı öncekinden ±%25'ten fazla sapmıyor.
Büyük sapmada ortam değişkeni KURAL_ONAYLA=true ise (elle çalıştırmada "onayla" girdisi) uyarıyla geçer.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

MAGIC = b"RSK1"
SCRAMBLE_KEY = b"RetroShield-Kural-Paketi-v1-yanlis-alarm-onleme"
MIN_RULES = 1000
MAX_CHANGE = 0.25
MAX_UNPACKED = 64 * 1024 * 1024
NAME_RE = re.compile(r"^RetroShield-Kurallar-(\d+)\.(\d+)\.(\d+)\.rsk$")
DATE_RE = re.compile(r"Retro Shield kural paketi (\d+)\.(\d+)\.(\d+)")
RULE_RE = re.compile(r"^(?:(?:private|global)\s+)*rule\s+\w+", re.M)


def unscramble(raw: bytes) -> str:
    if not raw.startswith(MAGIC):
        raise ValueError("paket RSK1 başlığıyla başlamıyor")
    mixed = raw[len(MAGIC):]
    key = bytearray()
    counter = 0
    while len(key) < len(mixed):
        key += hashlib.sha256(SCRAMBLE_KEY + counter.to_bytes(8, "big")).digest()
        counter += 1
    mixed_int = int.from_bytes(mixed, "big")
    key_int = int.from_bytes(bytes(key[:len(mixed)]), "big")
    data = (mixed_int ^ key_int).to_bytes(len(mixed), "big")
    with gzip.GzipFile(fileobj=__import__("io").BytesIO(data)) as handle:
        text = handle.read(MAX_UNPACKED + 1)
    if len(text) > MAX_UNPACKED:
        raise ValueError("paket beklenenden büyük")
    return text.decode("utf-8")


def info(path: Path) -> tuple[tuple[int, int, int], int]:
    name = NAME_RE.match(path.name)
    if not name:
        raise ValueError(f"paket adı geçersiz: {path.name}")
    version = tuple(int(x) for x in name.groups())
    text = unscramble(path.read_bytes())
    date = DATE_RE.search(text[:600])
    if not date:
        raise ValueError("paket başlığı okunamadı")
    if tuple(int(x) for x in date.groups()) != version:
        raise ValueError("paket adındaki sürüm ile içindeki sürüm uyuşmuyor")
    return version, len(RULE_RE.findall(text))  # başlıktaki sayıya güvenme, kuralları say


def pack_day(version: tuple[int, int, int]):
    year, month, last = version
    return datetime(year, month, last if last < 100 else last // 100, tzinfo=UTC).date()


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    approve = os.environ.get("KURAL_ONAYLA", "").lower() == "true"
    version, count = info(Path(argv[1]))
    today = datetime.now(UTC).date()
    day = pack_day(version)
    if abs((today - day).days) > 1:
        print(f"DURDU: paket tarihi {day}, bugün {today}", file=sys.stderr)
        return 1
    if count < MIN_RULES:
        print(f"DURDU: kural sayısı {count}, en az {MIN_RULES} olmalı", file=sys.stderr)
        return 1
    if len(argv) == 3 and Path(argv[2]).is_file():
        old_version, old_count = info(Path(argv[2]))
        if version < old_version:
            print(f"DURDU: sürüm {version}, önceki {old_version}'den küçük", file=sys.stderr)
            return 1
        change = abs(count - old_count) / old_count
        if change > MAX_CHANGE:
            if not approve:
                print(f"DURDU: kural sayısı {old_count} -> {count} (%{change * 100:.0f}); "
                      "bilinçli ise iş akışını 'onayla' girdisiyle elle çalıştırın", file=sys.stderr)
                return 1
            print(f"UYARI: büyük değişim onaylandı: {old_count} -> {count}")
    print(f"Denetim geçti: sürüm {'.'.join(map(str, version))}, {count} kural")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
