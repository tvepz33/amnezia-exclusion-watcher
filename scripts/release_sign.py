"""Утилита генерации ключей, подписи и верификации релизов Ed25519 (RFC 8032)."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from update_security import (  # noqa: E402
    RELEASE_ED25519_PUBLIC_KEY_HEX,
    create_release_signature_payload,
    ed25519_generate_keypair,
    verify_file_signature,
)


def _decode_seed(raw_key: str) -> bytes:
    cleaned = raw_key.strip()
    if len(cleaned) == 64 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
        return bytes.fromhex(cleaned)
    decoded = base64.b64decode(cleaned, validate=True)
    if len(decoded) != 32:
        raise ValueError("Приватный ключ Ed25519 должен быть 32 байта (64 hex или base64)")
    return decoded


def main() -> int:
    parser = argparse.ArgumentParser(description="Ed25519 release signing tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("keygen", help="Сгенерировать новую пару ключей Ed25519")

    p_sign = sub.add_parser("sign", help="Подписать артефакт релиза и создать .sig файл")
    p_sign.add_argument("file", help="Путь к подписываемому файлу (.exe)")
    p_sign.add_argument(
        "--output",
        default=None,
        help="Путь к выходному файлу подписи (по умолчанию <file>.sig)",
    )
    p_sign.add_argument(
        "--key-env",
        default="RELEASE_ED25519_PRIVATE_KEY",
        help="Имя переменной окружения с приватным ключом (hex или base64)",
    )

    p_ver = sub.add_parser("verify", help="Проверить .sig подпись файла")
    p_ver.add_argument("file", help="Путь к файлу (.exe)")
    p_ver.add_argument("sig", help="Путь к файлу подписи (.sig)")
    p_ver.add_argument(
        "--public-key",
        default=RELEASE_ED25519_PUBLIC_KEY_HEX,
        help="Публичный ключ Ed25519 в hex (по умолчанию встроенный)",
    )

    args = parser.parse_args()

    if args.cmd == "keygen":
        seed, pub = ed25519_generate_keypair()
        print(f"PRIVATE_KEY_HEX={seed.hex()}")
        print(f"PUBLIC_KEY_HEX={pub.hex()}")
        return 0

    if args.cmd == "sign":
        raw_key = os.environ.get(args.key_env, "").strip()
        if not raw_key:
            print(f"ERROR: Environment variable {args.key_env} is not set.", file=sys.stderr)
            return 2
        seed = _decode_seed(raw_key)
        target = Path(args.file)
        if not target.is_file():
            print(f"ERROR: File not found: {target}", file=sys.stderr)
            return 2
        payload = create_release_signature_payload(seed, target)
        out_path = Path(args.output) if args.output else target.with_name(target.name + ".sig")
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Signed {target.name} -> {out_path} (sha256={payload['sha256']})")
        return 0

    if args.cmd == "verify":
        target = Path(args.file)
        sig_file = Path(args.sig)
        sha = verify_file_signature(target, sig_file.read_bytes(), public_key_hex=args.public_key)
        print(f"OK: Verified {target.name} (sha256={sha})")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
