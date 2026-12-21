"""In-HA token renewal for the Lynk & Co integration.

Chain (each hop uses a different auth scheme — do not mix them up):

    refreshToken (30d, sliding)  --CA sign-->   app-services session token (~30min)
    session token  --CA sign-->  accessCode
    accessCode     --GRIC sign-->  7-day JWT (what gric-hf-api accepts)

  2026-12-14 real renewal observation: the refreshToken *value* stayed the same;
  only its expiry slid forward (30 days from the refresh).

Keeping this inside HA means no PC / adb / cron is needed after the first
seed: the state lives in a JSON file inside the HA config directory.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from typing import Any

import aiohttp

from .const import (
    CONF_APP_CODE,
    CONF_CA_KEY,
    CONF_CA_SECRET,
    CONF_GRIC_SECRET,
    CREDENTIAL_FIELDS,
)

_LOGGER = logging.getLogger(__name__)

AUTH_FILE_NAME = "lynkco_auth.json"
# The integration points this at hass.config.path(AUTH_FILE_NAME) during setup;
# the /config default keeps the standalone tools (tools/re) working unchanged.
_auth_file = f"/config/{AUTH_FILE_NAME}"


def configure_state_path(path: str) -> None:
    """Point the auth-state file at the active HA config directory (idempotent)."""
    global _auth_file
    _auth_file = path


def state_path() -> str:
    """Return the path of the persisted auth state (for logs/diagnostics)."""
    return _auth_file


OAUTH_BASE = "https://app-services.lynkco.com.cn"
REFRESH_PATH = "/auth/login/refresh"
ACCESS_CODE_PATH = "/auth/oauth2/access-code"
GRIC_BASE = "https://gric-api.geely.com"
GET_TOKEN_PATH = "/ms-midground-user/api/v1.0/user/auth/get/token"
HF_BASE = "https://gric-hf-api.geely.com"      # 车况/行程/流量所在网关（与 GRIC_BASE 不同主机）

# ------------------------------------------------------------------ 签名参数
# 3 个必填厂商签名参数由用户在配置流程里填写，存在 config entry 里，随安装导入；
# 本仓库**不含**任何密钥。车辆标识的 AES key/iv 是算法常量（跟 App 版本走），
# 不是用户机密，继续内置在文件末尾的 vehicle_identifier() 里。
# APP_CODE 可选：主路径是 CA 签名；配置了它且 CA 续期失败时作为兜底。
_CREDENTIALS: dict[str, str] = {
    CONF_CA_KEY: "",
    CONF_CA_SECRET: "",
    CONF_GRIC_SECRET: "",
    CONF_APP_CODE: "",
}


def configure_credentials(
    ca_key: str = "",
    ca_secret: str = "",
    gric_secret: str = "",
    app_code: str = "",
) -> None:
    """把配置条目里的签名参数注入本模块（setup / 配置流程 / 重新配置时调用）。"""
    _CREDENTIALS.update({
        CONF_CA_KEY: str(ca_key or "").strip(),
        CONF_CA_SECRET: str(ca_secret or "").strip(),
        CONF_GRIC_SECRET: str(gric_secret or "").strip(),
        CONF_APP_CODE: str(app_code or "").strip(),
    })


def missing_credentials() -> list[str]:
    """返回还缺哪些**必填**签名参数（字段名，不含值；APP_CODE 可选）。"""
    return [name for name in CREDENTIAL_FIELDS if not _CREDENTIALS.get(name)]


def credentials_configured() -> bool:
    return not missing_credentials()


GRIC_APP_ID = "GEELYCNCH001M0001"
GRIC_APP_VERSION = "4.2.6"

# 以下三项都是「你的车/你的设备」的标识，不再内置；运行时从配置条目或 JWT 里取
BUSINESS_DEVICE_ID = ""
VEHICLE_IDENTIFIER = ""
VEHICLE_SERIES = ""

# renew when the JWT has less than this left
JWT_MARGIN = 12 * 3600

# 服务端明确表示「这个登录会话已经失效，只能让用户重新登录」的业务码。
# 只有这些才转成 ConfigEntryAuthFailed（HA 才会弹出重新授权）；
# 网络错误、签名错误等仍按临时失败处理，等下一次轮询重试。
REAUTH_ERROR_CODES = frozenset({
    "user-crowded-out",              # 手机 App 手动登录，顶掉了 HA 的续期会话
    "user_refresh_invalid_expired",  # refreshToken 过期（超过 30 天没用）
    "user-login-invalid-expired",    # 会话 token 过期/无效
})


class LynkAuthError(Exception):
    """服务端拒绝了当前登录会话——必须让用户重新输入手机号/验证码。"""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}" if message else code)


def is_reauth_code(code: str | None) -> bool:
    """业务码是否表示「登录已死」，而不是一次可重试的临时失败。"""
    return str(code or "").strip().lower() in REAUTH_ERROR_CODES


# ---------------------------------------------------------------- state file
def load_state() -> dict[str, Any]:
    try:
        with open(_auth_file, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_private_json(path: str, payload: dict[str, Any]) -> None:
    """写 JSON 并强制 0600：这些文件里有 refreshToken / JWT。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)  # 覆盖已存在但权限更宽的文件
    except OSError:
        pass
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=1)


def save_state(state: dict[str, Any]) -> None:
    tmp = f"{_auth_file}.tmp"
    try:
        _write_private_json(tmp, state)
        os.replace(tmp, _auth_file)
    except OSError as err:
        _LOGGER.warning("lynkco: cannot persist %s: %s", _auth_file, err)


def save_token_file(path: str, payload: dict[str, Any]) -> None:
    """写 token 热加载文件（0600）；由 coordinator 在续期后调用。"""
    _write_private_json(path, payload)


def remove_runtime_files(token_file: str = "") -> list[str]:
    """删除集成自己写在配置目录里的运行态文件（删除集成条目时调用）。

    HA 只会删掉 config entry（3 个签名参数在 entry.data 里，随之删除），
    不会碰集成自己用 open() 写出来的文件，所以要在 async_remove_entry 里
    主动清理，否则删了集成、refreshToken/JWT 还留在磁盘上。
    """
    removed: list[str] = []
    targets = [_auth_file, f"{_auth_file}.tmp"]
    if token_file:
        targets += [token_file, f"{token_file}.tmp"]
    for path in targets:
        try:
            os.unlink(path)
        except FileNotFoundError:
            continue
        except OSError as err:
            _LOGGER.warning("lynkco: cannot remove %s: %s", path, err)
            continue
        removed.append(path)
    return removed


# ------------------------------------------------------------------ helpers
def jwt_exp(token: str) -> int:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return int(json.loads(base64.urlsafe_b64decode(part)).get("exp", 0))
    except (IndexError, ValueError, TypeError):
        return 0


def needs_renew(state: dict[str, Any]) -> bool:
    jwt = state.get("jwt") or ""
    if not jwt:
        return True
    return jwt_exp(jwt) - time.time() < JWT_MARGIN


def _ca_headers(method: str, path: str, params: dict[str, str], token: str) -> dict[str, str]:
    ts = str(int(time.time() * 1000))
    signed = {
        "x-ca-key": _CREDENTIALS[CONF_CA_KEY],
        "x-ca-nonce": str(uuid.uuid4()).upper(),
        "x-ca-timestamp": ts,
    }
    if token:
        signed["token"] = token
    query = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
    url = path + (f"?{query}" if query else "")
    parts = [method, "application/json; charset=utf-8", "", "", ""]
    parts += [f"{k}:{v}" for k, v in sorted(signed.items())]
    parts.append(url)
    sig = base64.b64encode(
        hmac.new(_CREDENTIALS[CONF_CA_SECRET].encode(), "\n".join(parts).encode(), hashlib.sha256).digest()
    ).decode()
    headers = dict(signed)
    headers.update({
        "x-ca-signature": sig,
        "x-ca-signature-headers": ",".join(sorted(signed)),
        "accept": "application/json; charset=utf-8",
        "ca_version": "1",
        "user-agent": "okhttp/3.12.6",
        "publicplatform": "Android",
        "x-app-id": GRIC_APP_ID,
        "x-app-version": "4.3.1",
    })
    return headers


def _gric_headers(device_id: str) -> dict[str, str]:
    return {
        "accept-language": "zh_CN",
        "x-api-signature-nonce": str(uuid.uuid4()),
        "x-api-signature-version": "2.1",
        "x-app-id": GRIC_APP_ID,
        "x-app-version": GRIC_APP_VERSION,
        "x-device-brand": "google",
        "x-device-model": "sdk_gphone64_arm64",
        "x-device-os-version": "Android 13 (API 33)",
        "x-device-id": device_id,
        "x-platform": "Android",
        "x-sales-platform": "LYNKCO",
        "x-tenant-id": "LYNKCO",
        "x-timestamp": str(int(time.time() * 1000)),
        "x-tsp-platform": "2",
        "x-vehicle-brand": "LYNKCO",
    }


def _gric_sign(method: str, path: str, headers: dict[str, str], body: str = "") -> str:
    lines = []
    for name in ("accept-language", "authorization"):
        if headers.get(name):
            lines.append(f"{name}:{headers[name]}")
    for k in sorted(k for k in headers if k.startswith("x-") and k != "x-signature" and headers[k]):
        lines.append(f"{k}:{headers[k]}")
    if body:
        lines.append(base64.b64encode(hashlib.md5(body.encode()).digest()).decode())
    lines.append(method.upper())
    lines.append(path)
    msg = "\n".join(lines)
    key = _CREDENTIALS[CONF_GRIC_SECRET].encode()
    return base64.b64encode(hmac.new(key, msg.encode(), hashlib.sha256).digest()).decode()


# -------------------------------------------------------------------- steps
def _appcode_headers(device_id: str) -> dict[str, str]:
    """旧版 refresh 用的 APPCODE 头；仅在配置了 app_code 且 CA 续期失败时兜底。"""
    return {
        "Authorization": f"APPCODE {_CREDENTIALS[CONF_APP_CODE]}",
        "accept": "application/json",
        "content-type": "application/json; charset=UTF-8",
        "publicplatform": "Android",
        "user-agent": "okhttp/3.12.6",
        "token": "",
        "gl_dev_id": device_id,
        "appversioncode": "4.3.1",
        "appversionname": "403101550",
        "gl_app_version": "4.3.1",
        "gl_app_build": "403101550",
        "x-ca-version": "1",
    }


async def _refresh_once(
    session: aiohttp.ClientSession,
    params: dict[str, str],
    headers: dict[str, str],
) -> tuple[dict[str, Any] | None, str, bool]:
    """试一种续期认证方式。

    返回 (响应 JSON | None, 错误描述, 是否允许换下一种认证)。
    只有收到响应但解析/业务失败时才允许兜底；连接层错误不换认证（同一主机，
    重试只会把超时翻倍）。
    """
    try:
        async with session.get(OAUTH_BASE + REFRESH_PATH, params=params, headers=headers,
                               timeout=aiohttp.ClientTimeout(total=25)) as resp:
            data = await resp.json(content_type=None)
    except (ValueError, aiohttp.ContentTypeError) as err:
        return None, f"non-JSON response ({type(err).__name__})", True
    except (aiohttp.ClientError, TimeoutError) as err:
        return None, f"connection error ({type(err).__name__}: {err})", False
    if not isinstance(data, dict):
        return None, "unexpected response type", True
    if str(data.get("code")) != "success":
        code = str(data.get("code") or "")
        message = str(data.get("message") or "")
        if is_reauth_code(code):
            # 会话本身被拒绝：换 APPCODE 认证方式也是同一个会话，不用再试。
            raise LynkAuthError(code, message)
        return None, f"code={data.get('code')!r} message={data.get('message')!r}", True
    return data, "", True


async def _refresh_session(session: aiohttp.ClientSession, state: dict[str, Any]) -> bool:
    rt = state.get("refresh_token") or ""
    if not rt:
        _LOGGER.error("lynkco: no refresh_token in %s", _auth_file)
        raise LynkAuthError("missing-refresh-token", "no refresh_token in auth state")
    device_id = state.get("app_device_id") or str(uuid.uuid4())
    params = {"refreshToken": rt, "deviceId": device_id,
              "deviceType": "Android", "appVersion": "4.3.1"}
    # 主路径：CA 签名（2026-12-14 实测可用）。配置了 APP_CODE 时作为兜底：
    # CA 签名/网关层失败才再试一次 APPCODE；网络层错误不重试（同一主机，重试无意义）。
    attempts: list[tuple[str, dict[str, str]]] = [
        ("CA signature", _ca_headers("GET", REFRESH_PATH, params, "")),
    ]
    if _CREDENTIALS.get(CONF_APP_CODE):
        attempts.append(("APPCODE", _appcode_headers(device_id)))

    data: dict[str, Any] | None = None
    errors: list[str] = []
    for index, (name, headers) in enumerate(attempts):
        payload, error, can_fallback = await _refresh_once(session, params, headers)
        if payload is not None:
            data = payload
            if index:
                _LOGGER.warning("lynkco: refresh succeeded via %s fallback", name)
            break
        errors.append(f"{name}: {error}")
        if index == 0 and len(attempts) > 1:
            if not can_fallback:
                break
            _LOGGER.warning("lynkco: %s refresh failed (%s); trying %s fallback",
                            name, error, attempts[1][0])
    if data is None:
        _LOGGER.warning("lynkco: refresh failed: %s", "; ".join(errors))
        return False
    dto = (data.get("data") or {}).get("centerTokenDto") or {}
    state["access_token"] = dto.get("token") or state.get("access_token")
    state["refresh_token"] = dto.get("refreshToken") or rt
    state["expire_at"] = dto.get("expireAt")
    state["refresh_expire_at"] = dto.get("refreshExpireAt")
    state["app_device_id"] = device_id
    return bool(state.get("access_token"))


async def _access_code(session: aiohttp.ClientSession, state: dict[str, Any]) -> str | None:
    token = state.get("access_token") or ""
    if not token:
        return None
    params = {"scope": "openid", "state": "vehiclenet"}
    async with session.get(OAUTH_BASE + ACCESS_CODE_PATH, params=params,
                           headers=_ca_headers("GET", ACCESS_CODE_PATH, params, token),
                           timeout=aiohttp.ClientTimeout(total=25)) as resp:
        data = await resp.json(content_type=None)
    code = (data.get("data") or {}).get("accessCode")
    if not code:
        payload_code = str(data.get("code") or "")
        if is_reauth_code(payload_code):
            raise LynkAuthError(payload_code, str(data.get("message") or ""))
        _LOGGER.warning("lynkco: access-code failed: %s", str(data)[:200])
    return code


async def _gric_jwt(session: aiohttp.ClientSession, code: str, device_id: str) -> str | None:
    body = json.dumps({"authCode": code, "identityType": "1"}, separators=(",", ":"))
    headers = _gric_headers(device_id)
    headers["x-signature"] = _gric_sign("POST", GET_TOKEN_PATH, headers, body)
    headers["accept"] = "application/json"
    headers["content-type"] = "application/json"
    async with session.post(GRIC_BASE + GET_TOKEN_PATH, headers=headers,
                            data=body.encode(),
                            timeout=aiohttp.ClientTimeout(total=25)) as resp:
        data = await resp.json(content_type=None)
    if str(data.get("code")) not in ("0",):
        _LOGGER.warning("lynkco: get/token failed: %s", str(data)[:200])
        return None
    return (data.get("data") or {}).get("accessToken")


async def renew(
    session: aiohttp.ClientSession,
    state: dict[str, Any],
    *,
    save: bool = True,
) -> str | None:
    """Run the whole chain; returns the new JWT (also mutates + persists state).

    `save=False` lets the config flow validate a fresh login (e.g. account
    check) before writing the state file — otherwise a reauth with the wrong
    account would already have replaced the stored login.
    """
    missing = missing_credentials()
    if missing:
        _LOGGER.error(
            "lynkco: 缺少签名参数（%s），无法续期。请在集成条目里「重新配置」补填。",
            "、".join(missing),
        )
        return None
    exp = state.get("expire_at")
    exp_ts = (exp / 1000 if isinstance(exp, (int, float)) and exp > 1e12 else exp) or 0
    if not state.get("access_token") or exp_ts - time.time() < 300:
        if not await _refresh_session(session, state):
            return None
        # refresh 可能已换发新的 refreshToken / 顺延到期时间；先落盘。
        # 后续 access-code 或 get/token 一旦失败，进程重启也不能把新 token 丢掉。
        if save:
            save_state(state)
    code = await _access_code(session, state)
    if not code:
        return None
    _biz = state.get("business_device_id") or state.get("app_device_id") or str(uuid.uuid4())
    jwt = await _gric_jwt(session, code, _biz)
    if not jwt:
        return None
    state["jwt"] = jwt
    state["jwt_iat"] = int(time.time())
    state.setdefault("business_device_id", BUSINESS_DEVICE_ID)
    if save:
        save_state(state)
    _LOGGER.info("lynkco: JWT renewed, valid until %s",
                 time.strftime("%Y-%m-%d %H:%M", time.localtime(jwt_exp(jwt))))
    return jwt


# ------------------------------------------------------- 首次登录（配置流程）
LOGIN_PATH = "/auth/login/mobileCodeLogin"
FAVORITE_PATH = "/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"
TRIP_PATH = "/ms-vehicle-trail/api/v1.0/journalLog/trip/listForPage"
VEH_AES_KEY = b"2cd8bafdd1c4789a"
VEH_AES_IV = b"765a61ce8a29a2e1"


async def login(session: aiohttp.ClientSession, mobile: str, code: str,
                app_device_id: str) -> dict[str, Any] | None:
    """短信验证码登录 → centerTokenDto（会话 token + 30 天 refreshToken）。"""
    if not (_CREDENTIALS[CONF_CA_KEY] and _CREDENTIALS[CONF_CA_SECRET]):
        _LOGGER.error("lynkco: 缺少登录密钥（ca_key / ca_secret），无法登录")
        return None
    params = {"deviceId": app_device_id, "mobile": mobile, "verificationCode": code}
    headers = _ca_headers("POST", LOGIN_PATH, params, "")
    async with session.post(OAUTH_BASE + LOGIN_PATH, params=params, headers=headers,
                            skip_auto_headers=("Content-Type",),
                            timeout=aiohttp.ClientTimeout(total=25)) as resp:
        data = await resp.json(content_type=None)
    if str(data.get("code")) != "success":
        _LOGGER.warning("lynkco: login failed: %s", str(data.get("message")))
        return None
    dto = (data.get("data") or {}).get("centerTokenDto") or {}
    if not dto.get("refreshToken"):
        return None
    return {
        "access_token": dto.get("token", ""),
        "refresh_token": dto.get("refreshToken", ""),
        "expire_at": dto.get("expireAt"),
        "refresh_expire_at": dto.get("refreshExpireAt"),
        "app_device_id": app_device_id,
    }


async def favorite_vehicles(session: aiohttp.ClientSession, jwt: str,
                            device_id: str) -> dict[str, Any] | None:
    """车辆列表 → vin / seriesCode（此接口不需要车辆头）。"""
    headers = _gric_headers(device_id)
    headers["authorization"] = jwt
    headers["x-signature"] = _gric_sign("GET", FAVORITE_PATH, headers)
    headers["accept"] = "application/json"
    async with session.get(GRIC_BASE + FAVORITE_PATH, headers=headers,
                           skip_auto_headers=("Content-Type",),
                           timeout=aiohttp.ClientTimeout(total=25)) as resp:
        data = await resp.json(content_type=None)
    payload = data.get("data")
    items = payload if isinstance(payload, list) else (payload or {}).get("data")
    if not items:
        _LOGGER.warning("lynkco: favorite-vehicles failed: %s", str(data)[:200])
        return None
    car = next((c for c in items if c.get("defaultCarFlag")), items[0])
    # 展示名必须随返回值带出，否则 config_flow 拿不到 → 设备名会退回条目标题
    # （车牌 / VIN 后 6 位）。优先 secondCategoryName（"03"），其次 seriesName，
    # 再退 itemName（"03劲Pro"）、modelCode，最后才是内部代号 modelName（"CS11"）。
    return {
        "vin": car.get("vin") or "",
        "series_code": car.get("seriesCode") or "",
        "plate": car.get("plateNo") or "",
        "second_category_name": car.get("secondCategoryName") or "",
        "series_name": car.get("seriesName") or "",
        "item_name": car.get("itemName") or "",
        "model_code": car.get("modelCode") or "",
        "model_name": car.get("modelName") or "",
    }


async def fetch_trips(session: aiohttp.ClientSession, jwt: str, device_id: str,
                      vehicle_identifier: str, vehicle_series: str,
                      start_ms: int, end_ms: int, page_size: int = 20) -> list[dict[str, Any]] | None:
    """行程记录（今日里程 / 上次行程用）。

    ⚠️ 两个签名坑（2026-12-08 实测，改这个接口前务必读）：
      1. **gric-hf-api 的 POST 不把 body 纳入待签串** —— `_gric_sign` 不传 body；
         传了 body 哈希会直接 `00A06`。这与 gric-api 的 `get/token` 相反。
      2. **不能发 `content-type` 头** —— 带上 `application/json` 会 `00A06`，
         去掉（并 skip aiohttp 自动加的那个）才 200。gric-api 那边带 content-type 却没事，
         两个网关规则不同，别互相抄。

    body 字段来自真实抓包：current/lastId/pageSize/startTime/endTime/version，
    早期猜的 pageNo/pageNum/pageIndex 全部会得 `1051N001 内部错误`。
    """
    body = json.dumps({"current": 1, "endTime": end_ms, "lastId": 0,
                       "pageSize": page_size, "startTime": start_ms, "version": 1},
                      separators=(",", ":"))
    headers = _gric_headers(device_id)
    headers["x-vehicle-identifier"] = vehicle_identifier
    headers["x-vehicle-series"] = vehicle_series
    headers["authorization"] = jwt
    headers["x-signature"] = _gric_sign("POST", TRIP_PATH, headers)   # 不传 body！
    headers["accept"] = "application/json"
    async with session.post(HF_BASE + TRIP_PATH, headers=headers, data=body.encode(),
                            skip_auto_headers=("Accept", "Accept-Encoding",
                                               "User-Agent", "Content-Type"),
                            timeout=aiohttp.ClientTimeout(total=25)) as resp:
        try:
            data = await resp.json(content_type=None)
        except ValueError:
            return None
    if str(data.get("code")) != "0":
        _LOGGER.warning("lynkco: trip list failed: %s", str(data)[:200])
        return None
    payload = data.get("data") or {}
    trips = payload.get("data") if isinstance(payload, dict) else None
    return trips if isinstance(trips, list) else None


def vehicle_identifier(vin: str) -> str:
    """X-VEHICLE-IDENTIFIER = base64(AES-128-CBC(key, iv, VIN))。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    data = vin.encode()
    pad = 16 - len(data) % 16
    data += bytes([pad]) * pad
    encryptor = Cipher(algorithms.AES(VEH_AES_KEY), modes.CBC(VEH_AES_IV)).encryptor()
    return base64.b64encode(encryptor.update(data) + encryptor.finalize()).decode()
