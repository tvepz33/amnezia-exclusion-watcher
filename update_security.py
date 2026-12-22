"""Криптографическая проверка обновлений (Ed25519 RFC 8032), валидация URL и безопасная замена EXE."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import shutil
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from ctypes import wintypes
from pathlib import Path
from typing import Callable

# ---------------------------------------------------------------------------
# Параметры безопасности обновлений
# ---------------------------------------------------------------------------

RELEASE_SIGNATURE_DOMAIN = b"amnezia-exclusion-watcher-release-v1:"
MIN_UPDATE_EXE_SIZE = 1_000_000  # 1 МБ
MAX_UPDATE_EXE_SIZE = 150 * 1024 * 1024  # 150 МБ
MAX_SIGNATURE_FILE_SIZE = 16 * 1024  # 16 КБ
MAX_API_RESPONSE_SIZE = 2 * 1024 * 1024  # 2 МБ

TRUSTED_GITHUB_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    }
)

# Встроенный публичный ключ Ed25519 (32 байта в hex) для проверки подлинности релизов.
# Соответствующий приватный ключ хранится в GitHub Actions Secret: RELEASE_ED25519_PRIVATE_KEY.
RELEASE_ED25519_PUBLIC_KEY_HEX = (
    "368861ffbcd85e74e1ec1e1f250fd45b4a3657cc411044e13754db7a02d0c7e7"
)


def get_ed25519_public_key_fingerprint(public_key_hex: str = RELEASE_ED25519_PUBLIC_KEY_HEX) -> str:
    """Вернуть короткий SHA-256 отпечаток встроенного публичного ключа Ed25519."""
    digest = hashlib.sha256(bytes.fromhex(public_key_hex.strip())).hexdigest().upper()[:16]
    return "-".join(digest[i : i + 4] for i in range(0, 16, 4))

# ---------------------------------------------------------------------------
# Чистая реализация Ed25519 по RFC 8032 (без сторонних криптобиблиотек)
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_point_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    p = point
    s = scalar
    while s > 0:
        if s & 1:
            q = _ed_point_add(q, p)
        p = _ed_point_add(p, p)
        s >>= 1
    return q


def _ed_point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % _P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _P != 0:
        return False
    return True


def _ed_point_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _ed_point_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    bits = int.from_bytes(encoded, "little")
    y = bits & ((1 << 255) - 1)
    sign = bits >> 255
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY, 0)
assert _BX is not None
_BASE_POINT = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY_POINT = (0, 1, 1, 0)


def _ed_clamp_scalar(h_prefix: bytes) -> int:
    buf = bytearray(h_prefix[:32])
    buf[0] &= 248
    buf[31] &= 127
    buf[31] |= 64
    return int.from_bytes(buf, "little")


def ed25519_generate_keypair() -> tuple[bytes, bytes]:
    """Сгенерировать криптостойкую пару ключей Ed25519 (seed_32_bytes, public_key_32_bytes)."""
    seed = secrets.token_bytes(32)
    return seed, ed25519_public_key_from_seed(seed)


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Вычислить 32-байтный публичный ключ Ed25519 из 32-байтного приватного seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed должен иметь длину ровно 32 байта")
    h = hashlib.sha512(seed).digest()
    a = _ed_clamp_scalar(h[:32])
    return _ed_point_encode(_ed_point_mul(a, _BASE_POINT))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Подписать сообщение по RFC 8032 (Ed25519) и вернуть 64-байтную подпись."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed должен иметь длину ровно 32 байта")
    h = hashlib.sha512(seed).digest()
    a = _ed_clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _ed_point_encode(_ed_point_mul(a, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _ed_point_encode(_ed_point_mul(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Проверить 64-байтную подпись Ed25519 (RFC 8032, строгая проверка каноничности S < L)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _ed_point_decode(public_key)
    if a_point is None:
        return False
    # Отклоняем вырожденные ключи малой подгруппы
    if _ed_point_equal(_ed_point_mul(8, a_point), _IDENTITY_POINT):
        return False

    r_bytes = signature[:32]
    r_point = _ed_point_decode(r_bytes)
    if r_point is None:
        return False

    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False

    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _L
    lhs = _ed_point_mul(s, _BASE_POINT)
    rhs = _ed_point_add(r_point, _ed_point_mul(k, a_point))
    return _ed_point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Хеширование и проверка подписи файлов релиза
# ---------------------------------------------------------------------------


def compute_file_sha256(path: str | Path) -> str:
    """Вычислить SHA-256 файла в нижнем регистре hex."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def build_release_signing_message(sha256_hex: str) -> bytes:
    """Сформировать доменно-разделённое сообщение для подписи релиза."""
    cleaned = sha256_hex.strip().lower()
    if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError("Некорректный SHA-256 хеш")
    return RELEASE_SIGNATURE_DOMAIN + cleaned.encode("ascii")


def create_release_signature_payload(seed: bytes, file_path: str | Path) -> dict[str, str]:
    """Создать JSON-манифест цифровой подписи Ed25519 для исполняемого файла релиза."""
    fp = Path(file_path)
    sha256_hex = compute_file_sha256(fp)
    msg = build_release_signing_message(sha256_hex)
    sig = ed25519_sign(seed, msg)
    pub = ed25519_public_key_from_seed(seed)
    return {
        "schema_version": 1,  # type: ignore[dict-item]
        "algorithm": "ed25519-sha256",
        "filename": fp.name,
        "sha256": sha256_hex,
        "signature": base64.b64encode(sig).decode("ascii"),
        "public_key": pub.hex(),
    }


def parse_signature_bytes(raw_bytes: bytes) -> tuple[bytes, str | None]:
    """Разобрать файл подписи (.sig JSON или сырые 64 байта / base64 / hex) -> (sig_64, expected_sha256)."""
    if not raw_bytes or len(raw_bytes) > MAX_SIGNATURE_FILE_SIZE:
        raise ValueError("Файл цифровой подписи пуст или превышает допустимый размер")

    # 1. Сырые 64 байта
    if len(raw_bytes) == 64:
        return raw_bytes, None

    text = raw_bytes.decode("utf-8", errors="strict").strip()
    if not text:
        raise ValueError("Файл цифровой подписи пуст")

    # 2. JSON-манифест подписи (предпочтительный формат)
    if text.startswith("{"):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("Некорректный JSON-формат файла подписи")
        alg = str(data.get("algorithm", "")).strip().lower()
        if alg and alg not in ("ed25519", "ed25519-sha256"):
            raise ValueError(f"Неподдерживаемый алгоритм подписи: {alg}")
        sig_b64 = str(data.get("signature", "")).strip()
        if not sig_b64:
            raise ValueError("В файле подписи отсутствует поле 'signature'")
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        if len(sig_bytes) != 64:
            raise ValueError("Некорректная длина подписи Ed25519")
        expected_sha = str(data.get("sha256", "")).strip().lower() or None
        if expected_sha is not None and (
            len(expected_sha) != 64 or any(c not in "0123456789abcdef" for c in expected_sha)
        ):
            raise ValueError("Некорректный SHA-256 в файле подписи")
        return sig_bytes, expected_sha

    # 3. Hex (128 символов) или Base64
    if len(text) == 128 and all(c in "0123456789abcdefABCDEF" for c in text):
        return bytes.fromhex(text), None

    sig_bytes = base64.b64decode(text, validate=True)
    if len(sig_bytes) != 64:
        raise ValueError("Некорректная длина подписи Ed25519")
    return sig_bytes, None


def verify_file_signature(
    file_path: str | Path,
    signature_raw: bytes,
    public_key_hex: str = RELEASE_ED25519_PUBLIC_KEY_HEX,
) -> str:
    """Проверить криптографическую подпись Ed25519 файла и вернуть его проверенный SHA-256."""
    pub_bytes = bytes.fromhex(public_key_hex.strip())
    if len(pub_bytes) != 32:
        raise ValueError("Некорректный встроенный публичный ключ Ed25519")

    sig_bytes, expected_sha = parse_signature_bytes(signature_raw)
    actual_sha = compute_file_sha256(file_path)

    if expected_sha is not None and not hmac.compare_digest(actual_sha, expected_sha):
        raise ValueError("Контрольная сумма SHA-256 скачанного файла не совпадает с подписью")

    msg = build_release_signing_message(actual_sha)
    if not ed25519_verify(pub_bytes, msg, sig_bytes):
        raise ValueError("Цифровая подпись Ed25519 обновления недействительна")

    return actual_sha


# ---------------------------------------------------------------------------
# Валидация PE-файла и доверенных HTTPS URL GitHub
# ---------------------------------------------------------------------------


def validate_pe_executable(file_path: str | Path) -> None:
    """Проверить, что файл имеет корректный Windows PE-заголовок (MZ + PE\\0\\0)."""
    fp = Path(file_path)
    with fp.open("rb") as fh:
        dos_header = fh.read(64)
        if len(dos_header) < 64 or dos_header[:2] != b"MZ":
            raise ValueError("Файл не является корректным исполняемым PE (.exe)")
        pe_offset = struct.unpack_from("<I", dos_header, 60)[0]
        if pe_offset < 64 or pe_offset > 1024 * 1024:
            raise ValueError("Некорректное смещение PE-заголовка")
        fh.seek(pe_offset)
        pe_sig = fh.read(4)
        if pe_sig != b"PE\x00\x00":
            raise ValueError("Отсутствует сигнатура PE-заголовка")


def is_trusted_github_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] = TRUSTED_GITHUB_HOSTS,
    required_repo: str | None = None,
) -> bool:
    """Проверить, что URL использует HTTPS и указывает на разрешённый домен GitHub."""
    if not isinstance(url, str):
        return False
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return False
    try:
        parsed = urllib.parse.urlparse(cleaned)
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    if host not in allowed_hosts:
        return False
    if parsed.port is not None and parsed.port != 443:
        return False
    if required_repo and host == "github.com":
        prefix = f"/{required_repo.strip('/')}/"
        if not parsed.path.lower().startswith(prefix.lower()):
            return False
    return True


def create_strict_ssl_context() -> ssl.SSLContext:
    """Создать строгий TLS-контекст (>= TLS 1.2, обязательная проверка сертификата и имени хоста)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _TrustedHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Запретить редиректы на HTTP или недоверенные домены."""

    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not is_trusted_github_url(newurl, allowed_hosts=self._allowed_hosts):
            raise urllib.error.URLError(f"Заблокирован редирект на недоверенный URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_trusted_https(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = 15.0,
    allowed_hosts: frozenset[str] = TRUSTED_GITHUB_HOSTS,
):
    """Открыть HTTPS URL только на разрешённых доменах с проверкой всех редиректов."""
    if not is_trusted_github_url(url, allowed_hosts=allowed_hosts):
        raise ValueError(f"Недоверенный URL загрузки: {url}")
    req = urllib.request.Request(url, headers=headers or {})
    opener = urllib.request.build_opener(
        _TrustedHTTPSRedirectHandler(allowed_hosts),
        urllib.request.HTTPSHandler(context=create_strict_ssl_context()),
    )
    return opener.open(req, timeout=timeout_s)


# ---------------------------------------------------------------------------
# Защищённая загрузка обновления и безопасная замена EXE без CMD
# ---------------------------------------------------------------------------


def _safe_unlink(path: Path | None) -> None:
    if path is None:
        return
    try:
        if path.exists() or path.is_symlink():
            path.unlink()
    except OSError:
        pass


def download_signature_bytes(
    signature_url: str,
    *,
    user_agent: str,
    timeout_s: float = 15.0,
) -> bytes:
    """Скачать файл цифровой подписи .sig с проверкой домена и лимита размера."""
    with open_trusted_https(
        signature_url,
        headers={"User-Agent": user_agent},
        timeout_s=timeout_s,
    ) as resp:
        raw = resp.read(MAX_SIGNATURE_FILE_SIZE + 1)
    if len(raw) > MAX_SIGNATURE_FILE_SIZE:
        raise ValueError("Файл цифровой подписи превышает максимально допустимый размер")
    if not raw:
        raise ValueError("Получен пустой файл цифровой подписи")
    return raw


def download_and_verify_update(
    download_url: str,
    dest_path: str | Path,
    *,
    signature_url: str | None = None,
    signature_bytes: bytes | None = None,
    public_key_hex: str = RELEASE_ED25519_PUBLIC_KEY_HEX,
    user_agent: str = "AmneziaExclusionWatcher",
    on_progress: Callable[[int, int], None] | None = None,
    timeout_s: float = 60.0,
    require_signature: bool = True,
    max_size: int = MAX_UPDATE_EXE_SIZE,
    min_size: int = MIN_UPDATE_EXE_SIZE,
) -> tuple[Path, str]:
    """Скачать обновление во временный файл, проверить размер, PE-заголовок и подпись Ed25519.

    Возвращает (путь_к_файлу, проверенный_sha256).
    При любой ошибке временные/повреждённые файлы гарантированно удаляются.
    """
    if not is_trusted_github_url(download_url):
        raise ValueError("URL загрузки обновления не принадлежит доверенному домену GitHub")

    if require_signature and signature_bytes is None:
        if not signature_url or not is_trusted_github_url(signature_url):
            raise ValueError("Отсутствует цифровая подпись релиза (.sig) на доверенном домене GitHub")
        signature_bytes = download_signature_bytes(
            signature_url,
            user_agent=user_agent,
            timeout_s=min(timeout_s, 20.0),
        )
        # Предварительно проверяем формат подписи до скачивания большого бинарника
        parse_signature_bytes(signature_bytes)

    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None

    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".update_", suffix=".part", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        downloaded = 0
        sha = hashlib.sha256()

        with os.fdopen(fd, "wb") as out:
            with open_trusted_https(
                download_url,
                headers={"User-Agent": user_agent},
                timeout_s=timeout_s,
            ) as resp:
                raw_total = resp.headers.get("Content-Length") or "0"
                expected_total = int(raw_total) if str(raw_total).isdigit() else 0
                if expected_total > max_size:
                    raise ValueError(
                        f"Размер обновления ({expected_total} байт) превышает лимит ({max_size} байт)"
                    )
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > max_size:
                        raise ValueError("Превышен максимально допустимый размер файла обновления")
                    out.write(chunk)
                    sha.update(chunk)
                    if on_progress is not None:
                        on_progress(downloaded, expected_total)

        if expected_total > 0 and downloaded != expected_total:
            raise ValueError(
                f"Загрузка обновления прервана ({downloaded} из {expected_total} байт)"
            )
        if downloaded < min_size:
            raise ValueError(f"Скачанный файл слишком мал ({downloaded} байт)")

        validate_pe_executable(tmp_path)

        if require_signature:
            assert signature_bytes is not None
            verified_sha = verify_file_signature(
                tmp_path, signature_bytes, public_key_hex=public_key_hex
            )
        else:
            verified_sha = sha.hexdigest().lower()

        os.replace(tmp_path, target)
        tmp_path = None
        return target, verified_sha
    except Exception:
        _safe_unlink(tmp_path)
        raise


def _is_reparse_point(path: Path) -> bool:
    """Проверить через Win32 GetFileAttributesW, является ли путь симлинком/junction."""
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
        if attrs == 0xFFFFFFFF:
            return False
        return bool(attrs & 0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except Exception:
        return path.is_symlink()


def _validate_exe_path_strict(path: str | Path, *, must_exist: bool = True) -> Path:
    raw = str(path).strip()
    if not raw or any(ord(c) < 32 for c in raw):
        raise ValueError("Путь к исполняемому файлу содержит недопустимые символы")
    if raw.startswith("\\\\") or raw.startswith("//"):
        raise ValueError("Сетевые UNC-пути запрещены для механизма самообновления")
    p = Path(raw)
    if not p.is_absolute():
        raise ValueError("Путь к исполняемому файлу должен быть абсолютным")
    if ".." in p.parts:
        raise ValueError("Путь не должен содержать переходы '..'")
    if p.suffix.lower() not in (".exe", ".new"):
        raise ValueError(f"Недопустимое расширение файла обновления: {p.suffix}")
    if _is_reparse_point(p):
        raise ValueError("Символические ссылки запрещены при обновлении")
    if must_exist and not p.is_file():
        raise FileNotFoundError(f"Файл не найден: {p}")
    return p.resolve()


def _wait_for_pid_exit(pid: int, timeout_s: float = 30.0) -> bool:
    """Ожидать завершения процесса по PID через Win32 WaitForSingleObject (с жёстким таймаутом)."""
    if pid <= 0 or pid == os.getpid():
        return True
    SYNCHRONIZE = 0x00100000
    WAIT_OBJECT_0 = 0x00000000
    k32 = ctypes.windll.kernel32
    handle = k32.OpenProcess(SYNCHRONIZE, False, int(pid))
    if not handle:
        # Процесс уже завершился
        return True
    try:
        res = k32.WaitForSingleObject(handle, int(max(1.0, timeout_s) * 1000))
        return res == WAIT_OBJECT_0
    finally:
        k32.CloseHandle(handle)


def launch_self_update_helper(
    new_exe: str | Path,
    current_exe: str | Path,
    pid: int,
    expected_sha256: str | None = None,
) -> Path:
    """Запустить верифицированный новый EXE в режиме --apply-update без CMD-скриптов."""
    src = _validate_exe_path_strict(new_exe, must_exist=True)
    dst = _validate_exe_path_strict(current_exe, must_exist=True)
    if dst.suffix.lower() != ".exe":
        raise ValueError("Целевой файл обновления должен иметь расширение .exe")

    validate_pe_executable(src)
    actual_sha = compute_file_sha256(src)
    if expected_sha256 is not None and not hmac.compare_digest(actual_sha, expected_sha256.lower()):
        raise ValueError("Целостность файла обновления нарушена перед запуском")

    # Убеждаемся, что у staged-файла расширение .exe для прямого запуска Windows
    helper_exe = src
    if src.suffix.lower() != ".exe":
        helper_exe = src.with_suffix(".exe")
        os.replace(src, helper_exe)

    flags = subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen(
        [
            str(helper_exe),
            "--apply-update",
            "--pid",
            str(int(pid)),
            "--source",
            str(helper_exe),
            "--target",
            str(dst),
            "--sha256",
            actual_sha,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )
    return helper_exe


def apply_staged_update(
    *,
    pid: int,
    source_exe: str | Path,
    target_exe: str | Path,
    expected_sha256: str,
    wait_timeout_s: float = 30.0,
    relaunch: bool = True,
) -> bool:
    """Безопасно заменить target_exe на source_exe с проверкой SHA-256 и откатом при сбое."""
    src = _validate_exe_path_strict(source_exe, must_exist=True)
    dst = _validate_exe_path_strict(target_exe, must_exist=True)
    if dst.suffix.lower() != ".exe":
        raise ValueError("Целевой файл должен иметь расширение .exe")

    # 1. Дождаться завершения старого процесса с жёстким таймаутом
    if not _wait_for_pid_exit(pid, timeout_s=wait_timeout_s):
        return False

    # 2. Перепроверить целостность и PE-заголовок исходного файла
    validate_pe_executable(src)
    src_sha = compute_file_sha256(src)
    if not hmac.compare_digest(src_sha, expected_sha256.strip().lower()):
        raise ValueError("SHA-256 исходного файла обновления не совпадает с ожидаемым")

    backup_path = dst.with_name(dst.name + ".bak")
    tmp_dst: Path | None = None
    backup_created = False

    try:
        # 3. Создать резервную копию текущего рабочего EXE для отката
        shutil.copy2(dst, backup_path)
        backup_created = True

        # 4. Скопировать новый EXE во временный файл в той же директории и проверить SHA-256
        fd, tmp_name = tempfile.mkstemp(prefix=".amnezia_upd_", suffix=".tmp", dir=str(dst.parent))
        os.close(fd)
        tmp_dst = Path(tmp_name)
        shutil.copy2(src, tmp_dst)
        if not hmac.compare_digest(compute_file_sha256(tmp_dst), src_sha):
            raise ValueError("Ошибка копирования файла обновления (несовпадение SHA-256)")

        # 5. Атомарная замена с ограниченным числом попыток (на случай временной блокировки AV)
        replaced = False
        last_err: OSError | None = None
        for _ in range(15):
            try:
                os.replace(tmp_dst, dst)
                tmp_dst = None
                replaced = True
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.5)
        if not replaced:
            raise OSError(f"Не удалось заменить исполняемый файл: {last_err}")

        # 6. Финальная проверка целостности обновлённого файла
        if not hmac.compare_digest(compute_file_sha256(dst), src_sha):
            raise ValueError("Финальная проверка SHA-256 после замены не пройдена")

        # 7. Запустить обновлённый EXE и попросить его очистить временные файлы
        if relaunch:
            flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            subprocess.Popen(
                [str(dst), "--cleanup-update", str(src)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
        return True
    except Exception:
        _safe_unlink(tmp_dst)
        # Безопасный откат на резервную копию
        if backup_created and backup_path.is_file():
            for _ in range(10):
                try:
                    os.replace(backup_path, dst)
                    break
                except OSError:
                    time.sleep(0.3)
        raise


def cleanup_update_artifacts(staged_path: str | Path, data_dir: str | Path, current_exe: str | Path) -> None:
    """Безопасно удалить временный staged-файл обновления (только внутри data_dir) и .bak."""
    try:
        allowed_root = Path(data_dir).resolve()
        candidate = Path(staged_path).resolve()
        # Разрешаем удалять только файлы внутри data_dir с префиксом update_v
        if candidate.parent == allowed_root and candidate.name.lower().startswith("update_v"):
            for _ in range(10):
                try:
                    if candidate.is_file() and not _is_reparse_point(candidate):
                        candidate.unlink()
                    break
                except OSError:
                    time.sleep(0.3)
    except Exception:
        pass

    try:
        cur = Path(current_exe).resolve()
        bak = cur.with_name(cur.name + ".bak")
        if bak.is_file() and not _is_reparse_point(bak):
            bak.unlink()
    except Exception:
        pass
