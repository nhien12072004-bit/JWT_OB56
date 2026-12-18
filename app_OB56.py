# ============================================================
#  Chỉ giữ route /token — các route likes/visit/accinfo/outfit/health đã bị xoá
#  Free Fire JWT API — OB56 / 1.135.3
# ============================================================

import os
import time
import asyncio
import logging
import struct
import hashlib
import hmac
import threading
import re
from typing import Tuple, Optional, List, Dict, Any

import httpx
from flask import Flask, request, jsonify

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

app = Flask(__name__)
app.config["JSON_AS_ASCII"] = False

_handler = logging.StreamHandler()
_handler.setFormatter(logging.Formatter(
    "[%(asctime)s] INFO in app: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
))
app.logger.handlers = [_handler]
app.logger.setLevel(logging.INFO)
app.logger.propagate = False
logging.getLogger("werkzeug").setLevel(logging.ERROR)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


# ══════════════════════════════════════════════════════════════════════════════
#  PROTOBUF
# ══════════════════════════════════════════════════════════════════════════════

class ProtoBuf:
    def __init__(self, data):
        self.data = data

    def varint(self, buffer: bytes, pos: int = 0) -> Tuple[int, int]:
        result, shift = 0, 0
        while shift < 64 and pos < len(buffer):
            byte = buffer[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result, pos
            shift += 7
        return result, pos

    def string(self, buffer: bytes, pos: int) -> Tuple[Any, int]:
        length, pos = self.varint(buffer, pos)
        newpos = min(pos + length, len(buffer))
        value = buffer[pos:newpos]
        try:
            value = value.decode("utf-8")
        except Exception:
            pass
        return value, newpos

    def fixed32(self, buffer: bytes, pos: int) -> Tuple[int, int]:
        if pos + 4 <= len(buffer):
            return struct.unpack("<I", buffer[pos:pos + 4])[0], pos + 4
        return 0, pos

    def fixed64(self, buffer: bytes, pos: int) -> Tuple[int, int]:
        if pos + 8 <= len(buffer):
            return struct.unpack("<Q", buffer[pos:pos + 8])[0], pos + 8
        return 0, pos

    def parse_field(self, buffer: bytes, pos: int) -> Tuple[int, Any, int]:
        if pos >= len(buffer):
            return 0, None, pos
        key, pos = self.varint(buffer, pos)
        field_number, wire_type = key >> 3, key & 0x7
        try:
            if wire_type == 0:
                value, pos = self.varint(buffer, pos)
            elif wire_type == 1:
                value, pos = self.fixed64(buffer, pos)
            elif wire_type == 2:
                value, pos = self.string(buffer, pos)
            elif wire_type == 5:
                value, pos = self.fixed32(buffer, pos)
            else:
                return field_number, None, pos
        except (struct.error, IndexError):
            return field_number, None, pos
        return field_number, value, pos

    def protobuf(self, buffer: Optional[bytes] = None, offset: int = 0) -> Dict[str, Any]:
        if buffer is None:
            buffer = self.data
        result = {}
        while offset < len(buffer):
            field_number, value, offset = self.parse_field(buffer, offset)
            if isinstance(value, bytes) and value:
                try:
                    nested = self.protobuf(value)
                    if nested:
                        value = nested
                except Exception:
                    pass
            key = str(field_number)
            result.setdefault(key, []).append(value)
        return {k: v[0] if len(v) == 1 else v for k, v in result.items()}


def _find_protobuf_start(raw: bytes) -> int:
    for i in range(min(len(raw) - 1, 512)):
        if raw[i] == 0x08:
            try:
                pb = ProtoBuf(raw)
                val, _ = pb.varint(raw, i + 1)
                if 1000000000 <= val <= 100000000000:
                    return i
            except Exception:
                continue
    return 0


def _pb_encode(fields: Dict) -> bytes:
    def enc_varint(value):
        value = int(value)
        result = []
        while value > 0x7F:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value)
        return bytes(result)

    def varint_field(fnum, value):
        return enc_varint((fnum << 3) | 0) + enc_varint(value)

    def ld_field(fnum, value):
        if isinstance(value, str):
            value = value.encode()
        return enc_varint((fnum << 3) | 2) + enc_varint(len(value)) + value

    packet = bytearray()
    for field, value in fields.items():
        field = int(field)
        if isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, dict):
                    packet.extend(ld_field(field, _pb_encode(item)))
                elif isinstance(item, int):
                    packet.extend(varint_field(field, item))
                elif isinstance(item, (str, bytes)):
                    packet.extend(ld_field(field, item))
        elif isinstance(value, dict):
            packet.extend(ld_field(field, _pb_encode(value)))
        elif isinstance(value, int):
            packet.extend(varint_field(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(ld_field(field, value))
    return bytes(packet)


# ══════════════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ══════════════════════════════════════════════════════════════════════════════

JWT_MAIN_KEY = b'4>!?DMF*4U+:T$.4'
JWT_MAIN_IV  = b'tru1*eN!tIC.b}j~'

RELEASE_VERSION     = "OB56"
CLIENT_VERSION      = "1.135.3"
CLIENT_VERSION_CODE = "2019121503"

MAJOR_LOGIN_URL = os.environ.get(
    "MAJOR_LOGIN_URL",
    "https://loginbp.ppmainecoonghj.com/MajorLogin",
)

USER_AGENT_JWT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"

OAUTH_HTTP_TIMEOUT = float(os.environ.get("OAUTH_HTTP_TIMEOUT", 12))
JWT_HTTP_TIMEOUT   = float(os.environ.get("JWT_HTTP_TIMEOUT", 15))

_OAUTH_HEADERS = {
    "User-Agent":      "UnityPlayer/2018.4.12f1",
    "Connection":      "Keep-Alive",
    "Accept-Encoding": "gzip",
    "Content-Type":    "application/x-www-form-urlencoded",
}

_JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-\.]+")


class OAuthRateLimitError(ValueError):
    def __init__(self, message: str, retry_after: Optional[float] = None):
        super().__init__(message)
        self.retry_after = retry_after


# ══════════════════════════════════════════════════════════════════════════════
#  HTTP / CRYPTO
# ══════════════════════════════════════════════════════════════════════════════

def _build_headers_jwt() -> dict:
    return {
        "User-Agent":      USER_AGENT_JWT,
        "Accept":          "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv":         str(int(time.time())),
        "X-Ga":            "v1 1",
        "Releaseversion":  RELEASE_VERSION,
        "Content-Type":    "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }


def _aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, AES.block_size))


def _make_async_client(timeout: float = JWT_HTTP_TIMEOUT,
                       max_conn: int = 20) -> httpx.AsyncClient:
    limits = httpx.Limits(
        max_connections=max_conn,
        max_keepalive_connections=max_conn,
        keepalive_expiry=30.0,
    )
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        limits=limits,
        http2=False,
        verify=False,
    )


# ══════════════════════════════════════════════════════════════════════════════
#  OAUTH + MAJOR LOGIN → JWT
# ══════════════════════════════════════════════════════════════════════════════

async def _get_access_token(uid: str, password: str,
                            client: Optional[httpx.AsyncClient] = None) -> Tuple[str, str, dict]:
    url = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"
    payload = (
        f"uid={uid}&password={password}"
        "&response_type=token&client_type=2"
        "&client_secret=2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
        "&client_id=100067"
    )
    own = client is None
    if own:
        client = _make_async_client(timeout=OAUTH_HTTP_TIMEOUT)
    try:
        resp = await client.post(url, data=payload, headers=_OAUTH_HEADERS)
        if resp.status_code == 429:
            ra = resp.headers.get("Retry-After")
            retry_after = None
            if ra:
                try:
                    retry_after = float(ra)
                except ValueError:
                    retry_after = None
            raise OAuthRateLimitError("OAuth HTTP 429", retry_after=retry_after)
        if resp.status_code != 200:
            raise ValueError(f"OAuth HTTP {resp.status_code}")
        try:
            data = resp.json()
        except Exception:
            raise ValueError("OAuth response không phải JSON")
        access_token = data.get("access_token", "0")
        open_id = data.get("open_id", "0")
        if not access_token or access_token == "0":
            raise ValueError(f"OAuth token rỗng cho uid={uid}")
        return access_token, open_id, data
    finally:
        if own:
            await client.aclose()


def _build_major_login_fields(open_id: str, access_token: str,
                              login_platform: int = 4, platform: int = 4) -> Dict:
    """
    MajorLogin fields aligned with OB56 / 1.135.3 capture.
    Fingerprint intentionally ARM + consistent device to keep emulator_score low.
    """
    fields = {}
    fields[3]  = time.strftime("%Y-%m-%d %H:%M:%S")
    fields[4]  = "free fire"
    fields[5]  = 1
    fields[7]  = CLIENT_VERSION
    # OS / device — match capture style but force ARM (capture was x86 → is_emulator=True)
    fields[8]  = "Android OS 9 / API-28 (SKQ1.211006.001/V13.0.11.0.SKDINXM)"
    fields[9]  = "Handheld"
    fields[10] = "VINAPHONE"
    fields[11] = "WIFI"
    fields[12] = 960
    fields[13] = 540
    fields[14] = "160"
    fields[15] = "AArch64 | 2000 | 8"                    # ARM64, tránh x86 flag
    fields[16] = 3940
    fields[17] = "Adreno (TM) 540"
    fields[18] = "OpenGL ES 3.2 (4.5.0 - Build 31.0.101.2135)"
    fields[19] = "Google|df1098df-26e7-4b76-a5c5-a1535889868e"
    fields[20] = "1.53.27.164"
    fields[21] = "vn"
    fields[22] = str(open_id)
    fields[23] = int(login_platform)
    fields[24] = "Handheld"
    fields[25] = "Xiaomi 2107113SI"
    fields[26] = "VN"
    fields[29] = str(access_token)
    fields[30] = 1
    fields[41] = "VINAPHONE"
    fields[42] = "WIFI"
    # signature / resource counters từ capture OB56
    fields[57] = "1ac4b80ecf0478a44203bf8fac6120f5"
    fields[60] = 128886
    fields[61] = 116903
    fields[62] = 7998
    fields[63] = 5772
    fields[64] = 123472
    fields[65] = 128886
    fields[66] = 123472
    fields[67] = 128886
    fields[70] = 4
    fields[73] = 3
    fields[74] = "/data/app/com.dts.freefireth-roUUGJhJOdoUlM4hWrOiLg==/lib/arm64"
    fields[76] = 1
    fields[77] = "5c88d87289ac28a96ef28de08b51e00c|/data/app/com.dts.freefireth-roUUGJhJOdoUlM4hWrOiLg==/base.apk"
    fields[78] = 6
    fields[79] = 2
    fields[81] = "64"
    fields[83] = CLIENT_VERSION_CODE
    fields[85] = 3
    fields[86] = "OpenGLES2"
    fields[87] = 4095
    fields[88] = 4
    fields[92] = 10411
    fields[93] = "3rd_party"                             # capture channel
    fields[94] = "KqsHTyTkQl6p7a3hM/ZvW7BjTrmBANnEcgu/fH80br0zD/VtyQ7Y4q2fvsgLd+iz6CP+C613b0Chpe6TClsvGbu+OiU="
    fields[95] = 2000000
    fields[96] = '{"cur_rate":null,"support_etc2":false}'
    fields[97] = 1
    fields[98] = 1
    fields[99] = str(platform)
    fields[100] = str(platform)
    fields[102] = bytes.fromhex(
        "41071745025e5c0244045d1654034159136f5f0758565e240a1457641758565c4b6e010665"
    )
    fields[104] = 62184
    fields[105] = 1
    fields[106] = (
        "https://dl.cdn.freefiremobile.com/live/ABHotUpdates/"
        "|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/"
        "|6a424c8e9"
    )
    fields[107] = "1.4ef81b4991eb0446"
    return fields


def _parse_login_res(raw: bytes) -> Optional[Dict]:
    if not raw or len(raw) < 50:
        return None
    pb_start = _find_protobuf_start(raw)
    try:
        pb = ProtoBuf(raw[pb_start:])
        res = pb.protobuf()
    except Exception as e:
        app.logger.error(f"[JWT] Parse protobuf fail: {e}")
        return None

    def _get(key, default=None):
        v = res.get(key)
        if isinstance(v, list):
            return v[0] if v else default
        return v if v is not None else default

    acc_id = _get("1")
    server = _get("3")
    login_token = _get("8")
    base_url = _get("10")
    login_time = _get("21")

    if not login_token or (isinstance(login_token, str) and login_token.count(".") != 2):
        m = _JWT_RE.search(raw)
        if m:
            login_token = m.group(0).decode("utf-8", errors="ignore")

    if isinstance(server, bytes):
        try:
            server = server.decode("utf-8")
        except Exception:
            server = ""
    if isinstance(login_token, bytes):
        try:
            login_token = login_token.decode("utf-8")
        except Exception:
            login_token = ""
    if isinstance(base_url, bytes):
        try:
            base_url = base_url.decode("utf-8")
        except Exception:
            base_url = ""

    if not login_token or not isinstance(login_token, str) or login_token.count(".") != 2:
        return None

    return {
        "account_id": int(acc_id) if acc_id else 0,
        "server": str(server) if server else "",
        "login_token": str(login_token),
        "base_url": str(base_url) if base_url else "",
        "login_time": int(login_time) if login_time else 0,
    }


async def create_jwt(uid: str, password: str,
                     client: Optional[httpx.AsyncClient] = None) -> Tuple[str, str, str]:
    """OAuth guest + MajorLogin → (jwt, region, server_url)."""
    own = client is None
    if own:
        client = _make_async_client()
    try:
        access_token, open_id, oauth_data = await _get_access_token(uid, password, client)
        platform = oauth_data.get("platform", 4)
        login_platform = oauth_data.get("login_platform", platform)
        fields = _build_major_login_fields(
            open_id, access_token,
            login_platform=login_platform, platform=platform,
        )
        body = _aes_cbc_encrypt(_pb_encode(fields), JWT_MAIN_KEY, JWT_MAIN_IV)
        resp = await client.post(
            MAJOR_LOGIN_URL,
            content=body,
            headers=_build_headers_jwt(),
        )
        if resp.status_code != 200:
            raise ValueError(f"MajorLogin HTTP {resp.status_code}")
        raw = resp.content
        if not raw:
            raise ValueError("MajorLogin trả empty body")
        parsed = _parse_login_res(raw)
        if not parsed:
            raise ValueError(f"MajorLogin response không parse được (len={len(raw)})")
        token = parsed["login_token"]
        region = parsed["server"]
        server_url = parsed["base_url"] or "https://clientbp.ppmainecoonghj.com"
        return token, region, server_url
    finally:
        if own:
            await client.aclose()


# ══════════════════════════════════════════════════════════════════════════════
#  ROUTE — chỉ /token
# ══════════════════════════════════════════════════════════════════════════════

# ══════════════════════════════════════════════════════════════════════════════
#  ANTI-SPAM: cache, gộp request trùng, rate limit, API key (bộ nhớ trong)
# ══════════════════════════════════════════════════════════════════════════════

API_KEY          = os.environ.get("API_KEY", "").strip()
TOKEN_CACHE_TTL  = float(os.environ.get("TOKEN_CACHE_TTL", 3600))
RATE_LIMIT       = int(os.environ.get("RATE_LIMIT", 10))          # request / cửa sổ / IP
RATE_WINDOW      = float(os.environ.get("RATE_WINDOW", 60))
UID_RATE_LIMIT   = int(os.environ.get("UID_RATE_LIMIT", 5))       # lần gọi upstream / cửa sổ / uid
DEFAULT_BACKOFF  = float(os.environ.get("UPSTREAM_BACKOFF", 60))

_lock = threading.Lock()
_cache: Dict[str, Tuple[float, Dict]] = {}       # key -> (hết hạn, kết quả)
_inflight: Dict[str, "_Flight"] = {}             # key -> lần login đang chạy
_hits: Dict[str, List[float]] = {}               # "ip:..."/"uid:..." -> mốc thời gian
_blocked_until = 0.0                             # backoff khi upstream rate limit


class _Flight:
    def __init__(self):
        self.event = threading.Event()
        self.result: Optional[Dict] = None
        self.error: Optional[Exception] = None


def _cache_key(uid: str, password: str) -> str:
    return hashlib.sha256(f"{uid}\0{password}".encode()).hexdigest()


def _rate_ok(bucket: str, limit: int) -> Tuple[bool, float]:
    """Cửa sổ trượt. Trả (được phép, số giây phải chờ)."""
    now = time.time()
    with _lock:
        if len(_hits) > 10000:  # dọn bớt để không phình bộ nhớ
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > RATE_WINDOW]:
                _hits.pop(k, None)
        q = [t for t in _hits.get(bucket, []) if now - t < RATE_WINDOW]
        if len(q) >= limit:
            _hits[bucket] = q
            return False, max(1.0, RATE_WINDOW - (now - q[0]))
        q.append(now)
        _hits[bucket] = q
        return True, 0.0


def _too_many(wait: float, msg: str):
    resp = jsonify({"success": False, "error": msg, "retry_after": int(wait)})
    resp.status_code = 429
    resp.headers["Retry-After"] = str(int(wait))
    return resp


def _client_ip() -> str:
    fwd = request.headers.get("X-Forwarded-For", "")
    return fwd.split(",")[0].strip() if fwd else (request.remote_addr or "?")


def _fetch_token(uid: str, password: str) -> Dict:
    """Gọi upstream, có cache + gộp request trùng + backoff."""
    global _blocked_until
    key = _cache_key(uid, password)
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return {**hit[1], "cached": True}
        flight = _inflight.get(key)
        leader = flight is None
        if leader:
            if _blocked_until > now:
                raise OAuthRateLimitError("Upstream đang giới hạn, thử lại sau",
                                          _blocked_until - now)
            flight = _inflight[key] = _Flight()
    if not leader:
        flight.event.wait(timeout=OAUTH_HTTP_TIMEOUT + JWT_HTTP_TIMEOUT + 5)
        if flight.error:
            raise flight.error
        if flight.result is None:
            raise ValueError("Hết thời gian chờ request trùng")
        return {**flight.result, "cached": True}

    try:
        ok, wait = _rate_ok(f"uid:{uid}", UID_RATE_LIMIT)
        if not ok:
            raise OAuthRateLimitError("Uid này gọi quá nhiều lần", wait)
        try:
            token, region, server_url = asyncio.run(create_jwt(uid, password))
        except OAuthRateLimitError as e:  # upstream 429 → nhớ backoff
            e.retry_after = e.retry_after or DEFAULT_BACKOFF
            with _lock:
                _blocked_until = time.time() + e.retry_after
            raise
        result = {"token": token, "region": region, "server_url": server_url}
        with _lock:
            if len(_cache) > 5000:
                for k in [k for k, v in _cache.items() if v[0] <= time.time()]:
                    _cache.pop(k, None)
            _cache[key] = (time.time() + TOKEN_CACHE_TTL, result)
        flight.result = result
        return {**result, "cached": False}
    except Exception as e:
        flight.error = e
        raise
    finally:
        with _lock:
            _inflight.pop(key, None)
        flight.event.set()


# ══════════════════════════════════════════════════════════════════════════════
#  ROUTE — chỉ /token
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/token", methods=["GET", "POST"])
def get_token():
    if API_KEY:
        sent = request.headers.get("X-API-Key", "") or request.args.get("api_key", "")
        if not hmac.compare_digest(sent, API_KEY):
            return jsonify({"success": False, "error": "API key không hợp lệ"}), 401

    ok, wait = _rate_ok(f"ip:{_client_ip()}", RATE_LIMIT)
    if not ok:
        return _too_many(wait, "Quá nhiều request, thử lại sau")

    src = (request.get_json(silent=True) or {}) if request.method == "POST" else request.args
    uid = str(src.get("uid", "")).strip()
    password = str(src.get("password", "")).strip()
    if not uid or not password:
        return jsonify({"error": "uid và password là bắt buộc"}), 400
    try:
        r = _fetch_token(uid, password)
        return jsonify({"success": True, "uid": uid, **r})
    except OAuthRateLimitError as e:
        return _too_many(e.retry_after or DEFAULT_BACKOFF, str(e))
    except ValueError as e:
        return jsonify({"success": False, "error": str(e)}), 401
    except Exception as e:
        return jsonify({"success": False, "error": f"Internal error: {e}"}), 500


# ══════════════════════════════════════════════════════════════════════════════
#  STARTUP
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app.logger.info(f"JWT Token API — {RELEASE_VERSION} / {CLIENT_VERSION} | route: /token")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 26131)), debug=False)
