"""Kural paketini güncelleme imzası biçiminde imzalar (GitHub Actions içinde çalışır).

Kullanım: KURAL_IMZA_ANAHTARI=<PEM> python scripts/kural_imzala.py <RetroShield-Kurallar-y.a.g.rsk>

Yalnızca kurallara yetkili ayrı anahtarla imzalar; uygulama güncelleme anahtarlarıyla ilgisi yoktur.
İmza, `<paket>.imza` olarak paketin yanına yazılır ve açık anahtarla hemen doğrulanır.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import sys
from pathlib import Path

APP_ID = "retro-shield-kurallar"
NAME_RE = re.compile(r"^RetroShield-Kurallar-(\d+\.\d+\.\d+)\.rsk$")


def sign(pack: Path, private_pem: bytes) -> tuple[bytes, str]:
    """İmza dosyasının içeriğini ve imzalayan anahtarın açık (SPKI, base64) halini verir."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    match = NAME_RE.match(pack.name)
    if not match:
        raise ValueError("paket adı RetroShield-Kurallar-<yıl.ay.gün>.rsk olmalı")
    data = pack.read_bytes()
    body = (f"retro-guncelleme-1\nuygulama: {APP_ID}\nsurum: {match.group(1)}\n"
            f"dosya: {pack.name}\nboyut: {len(data)}\nsha256: {hashlib.sha256(data).hexdigest()}\n")
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("anahtar ECDSA P-256 olmalı")
    r, s = decode_dss_signature(key.sign(body.encode(), ec.ECDSA(hashes.SHA256())))
    sig = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()
    spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    return (body + f"imza: {sig}\n").encode(), base64.b64encode(spki).decode()


def main(argv: list[str]) -> int:
    pem = os.environ.get("KURAL_IMZA_ANAHTARI", "")
    if len(argv) != 2 or not pem:
        print("kullanım: KURAL_IMZA_ANAHTARI=<PEM> kural_imzala.py <paket.rsk>", file=sys.stderr)
        return 2
    pack = Path(argv[1])
    text, _public = sign(pack, pem.encode())
    out = pack.with_name(pack.name + ".imza")
    out.write_bytes(text)
    print(out, len(text))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
