"""YARA Forge "core" paketinden, lisansı dağıtıma uygun olan kuralları ayıklayıp Retro Shield
kural paketini üretir.

Kullanım: python scripts/kural_paketi.py <yara-forge-rules-core.zip> <çıktı klasörü>
[<önceki paket .rsk>]

Çıktı: RetroShield-Kurallar-<yıl.ay.gün*100+sıra>.rsk (gzip'li, karıştırılmış kural metni) ve
KURAL-LISANSLARI.txt.
.rsk dosyasının imzası emir'in imza aracıyla atılır. Lisansı belirtilmemiş ("NO LICENSE SET"),
GPL ve Cuckoo/CAPE lisanslı kaynaklar alınmaz.
"""

from __future__ import annotations

import gzip
import hashlib
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

# Karıştırma gizlilik için değil, yanlış alarm içindir: kural metni zararlı örüntüleri düz yazı
# taşıdığından başka antivirüsler dosyayı keser. src/retroshield/services/rule_pack.py ile aynı
# olmalı (tests/test_own_engine.py denetler).
MAGIC = b"RSK1"
SCRAMBLE_KEY = b"RetroShield-Kural-Paketi-v1-yanlis-alarm-onleme"


def scramble(text: str) -> bytes:
    data = gzip.compress(text.encode("utf-8"), 9, mtime=0)
    key = bytearray()
    counter = 0
    while len(key) < len(data):
        key += hashlib.sha256(SCRAMBLE_KEY + counter.to_bytes(8, "big")).digest()
        counter += 1
    mixed = int.from_bytes(data, "big") ^ int.from_bytes(bytes(key[:len(data)]), "big")
    return MAGIC + mixed.to_bytes(len(data), "big")


# Retro Shield'ın kendi kuralı: standart EICAR deneme dosyasını tanır (zararsızdır, ürünün
# çalıştığını denemek içindir). Metin onaltılık yazıldı, böylece paketin kendisi başka
# antivirüslerde EICAR sayılmaz.
OWN_RULES = """
rule RetroShield_EICAR_Deneme_Dosyasi
{
	meta:
		description = "EICAR standart antivirus deneme dosyasi (zararsiz)"
		author = "Retro Shield"
	strings:
		$a = {
			58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34
			28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D
			53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55
			53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A
		}
	condition:
		filesize < 200 and $a at 0
}
"""

MIN_RULES = 1000  # bundan azsa kaynak bozuk demektir, paket üretilmez
BLOCK_START = "/*\n * YARA Rule Set\n"
ALLOWED = (
    ("DRL-1.1", re.compile(r"Detection Rule License \(DRL\) 1\.1")),
    ("BSD-2-Clause", re.compile(r"2-Clause BSD License|BSD 2-Clause License", re.I)),
    ("BSD", re.compile(r"Redistribution and use in source and binary forms", re.I)),
    ("Apache-2.0", re.compile(r"Apache License\s+Version 2\.0")),
    ("MIT", re.compile(r"^\s*MIT License", re.M)),
)
BLOCKED = re.compile(r"GNU GENERAL PUBLIC LICENSE|Cuckoo|NO LICENSE SET", re.I)


@dataclass
class Source:
    name: str
    url: str
    commit: str
    license_id: str
    license_text: str
    rules: int
    body: str


def license_of(text: str) -> str | None:
    if BLOCKED.search(text):
        return None
    for ident, pattern in ALLOWED:
        if pattern.search(text):
            return ident
    return None


# Gerçek Windows dosyalarında (Visual Studio, Kaspersky, NSIS kaldırıcısı) yanlış alarm veren
# kurallar; ölçümle bulundu, pakete alınmaz.
EXCLUDED_RULES = (
    "ESET_Sparklinggoblin_Chacha20",
    "DITEKSHEN_MALWARE_Win_Agentteslav3",
    "DITEKSHEN_INDICATOR_TOOL_UAC_NSISUAC",
    "SIGNATURE_BASE_HKTL_Cobaltstrike_Beacon_XOR_Strings",
)


def drop_rules(body: str, names: tuple[str, ...] = EXCLUDED_RULES) -> str:
    for name in names:
        body = re.sub(rf"^(?:(?:private|global) )*rule {re.escape(name)}\b.*?^\}}[ \t]*\n", "",
                      body, flags=re.S | re.M)
    return body


def parse(package: str) -> tuple[str, list[Source], int]:
    head, *blocks = package.split(BLOCK_START)
    imports = "".join(line + "\n" for line in head.splitlines() if line.startswith("import "))
    skipped = 0
    kept: list[Source] = []
    for block in blocks:
        name = re.search(r"Repository Name: (.*)", block)
        url = re.search(r"Repository: (.*)", block)
        commit = re.search(r"Git Commit: (.*)", block)
        count = re.search(r"Number of Rules: (\d+)", block)
        lic = re.search(r" \* LICENSE\n \* \n(.*?)\*/\n", block, re.S)
        if not (name and url and commit and count and lic):
            skipped += 1
            continue
        text = re.sub(r"\n \* ?", "\n", lic.group(1)).strip(" *\n")
        ident = license_of(text)
        if ident is None:
            skipped += int(count.group(1))
            continue
        body = drop_rules(block[lic.end():])
        kept.append(Source(name.group(1).strip(), url.group(1).strip(), commit.group(1).strip(),
                           ident, text, int(count.group(1)), body))
    return imports, kept, skipped


def build(zip_path: Path, out_dir: Path, date: str) -> tuple[Path, Path]:
    import yara_x

    with zipfile.ZipFile(zip_path) as zf:
        member = next(n for n in zf.namelist() if n.endswith(".yar"))
        package = zf.read(member).decode("utf-8", "replace")
    imports, sources, skipped = parse(package)
    if sum(s.rules for s in sources) < MIN_RULES:
        raise SystemExit("kaynak paketten beklenenden az kural çıktı; yayımlanmadı")
    total = sum(s.rules for s in sources) + 1
    header = (f"/* Retro Shield kural paketi {date}\n * Kaynak: YARA Forge (core), "
              f"{total} kural, {len(sources)} kaynak; lisansı uygun olmayan {skipped} kural alınmadı.\n"
              " * Ayrıntı ve lisans metinleri: KURAL-LISANSLARI.txt */\n\n")
    text = header + imports + "\n" + OWN_RULES + "\n" + "\n".join(
        f"// Kaynak: {s.name} ({s.url}) lisans: {s.license_id}\n{s.body}" for s in sources)
    if any(re.search(rf"\brule {n}\b", text) for n in EXCLUDED_RULES):
        raise SystemExit("dışlanan kural pakette kaldı; yayımlanmadı")
    yara_x.compile(text)  # derlenmeyen paket yayımlanmaz
    out_dir.mkdir(parents=True, exist_ok=True)
    pack = out_dir / f"RetroShield-Kurallar-{date}.rsk"
    pack.write_bytes(scramble(text))
    notes = ["Retro Shield kural paketinin üçüncü taraf kuralları ve lisansları", "=" * 60, "",
             f"Paket tarihi: {date}. Kaynak derleme: YARA Forge (https://github.com/YARAHQ/yara-forge).",
             "Aşağıdaki kuralların telif hakkı sahiplerine teşekkür ederiz. Her kural, kendi",
             "kaynağının lisansı altındadır; lisans metinleri aşağıda olduğu gibi verilmiştir.",
             "Not: .rsk dosyası bilinen bir anahtarla karıştırılmıştır. Bu gizlilik için değil, kural",
             "metinlerindeki zararlı yazılım örüntülerini başka antivirüslerin yanlışlıkla bulgu",
             "saymasını önlemek içindir; kurallar uygulamada bellekte açılır, imza karışık dosyayı",
             "denetler.", ""]
    for s in sources:
        notes += ["-" * 60, f"{s.name}  ({s.rules} kural, {s.license_id})",
                  f"Depo: {s.url}   Sürüm: {s.commit}", "", s.license_text, ""]
    licenses = out_dir / "KURAL-LISANSLARI.txt"
    licenses.write_text("\n".join(notes), encoding="utf-8")
    return pack, licenses


def next_version(today, previous: Path | None) -> str:
    """Sürüm: yıl.ay.(gün*100+sıra).

    Aynı gün ikinci paket sırayı artırır; önceki paketten küçük olmaz.
    """
    version = (today.year, today.month, today.day * 100 + 1)
    if previous is not None:
        m = re.match(r"^RetroShield-Kurallar-(\d+)\.(\d+)\.(\d+)\.rsk$", previous.name)
        if m:
            old = tuple(int(x) for x in m.groups())
            if old >= version:
                if old[:2] == version[:2] and old[2] >= 100 and old[2] // 100 == today.day:
                    version = (old[0], old[1], old[2] + 1)
                else:
                    raise SystemExit("önceki paketin sürümü bugünkünden büyük; yayımlanmadı")
    return ".".join(map(str, version))


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4):
        print(__doc__)
        return 2
    from datetime import UTC, datetime

    previous = Path(argv[3]) if len(argv) == 4 and Path(argv[3]).is_file() else None
    version = next_version(datetime.now(UTC).date(), previous)
    pack, lic = build(Path(argv[1]), Path(argv[2]), version)
    print(pack, pack.stat().st_size, lic)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
