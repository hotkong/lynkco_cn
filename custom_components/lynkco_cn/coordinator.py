"""Coordinator: poll the signed vehicle-status endpoint and renew the JWT in-place."""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import timedelta
from typing import Any

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from . import auth as lynk_auth
from .const import DOMAIN, HOST, STATUS_PATH, build_headers
from .geocode import async_reverse_geocode

_LOGGER = logging.getLogger(__name__)

# errors that mean "the JWT is no longer good" -> renew once and retry
_JWT_ERRORS = {"00A12", "00A06", "00A02"}

# 行程记录另算一次请求，别跟着 5 分钟的轮询走（避免请求量翻倍）
_TRIP_INTERVAL = 15 * 60
# 一次拉 7 天：既够算「今日里程」，也能取到「最近一次行程」（今天没开车时仍有值）
_TRIP_WINDOW_DAYS = 7


class LynkCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Fetch /status/latest with a freshly computed signature every poll."""

    def __init__(
        self,
        hass: HomeAssistant,
        token: str,
        device_id: str,
        vehicle_identifier: str,
        vehicle_series: str,
        scan_interval: int,
        token_file: str,
        geocode_provider: str = "auto",
        amap_key: str = "",
        device_name: str = "领克",
        model_name: str = "",
        plate: str = "",
        sign_key: str = "",
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=timedelta(seconds=scan_interval),
        )
        self._session = async_get_clientsession(hass)
        self._token = token
        self._device_id = device_id
        self._vehicle_identifier = vehicle_identifier
        self._vehicle_series = vehicle_series
        self._token_file = token_file
        self._token_mtime: float = 0.0
        self._geocode_provider = geocode_provider
        self._amap_key = amap_key
        # 逆地理编码结果（给「位置地址」传感器用）
        self.address: str | None = None
        self.last_ok_ts: float = 0.0
        # 行程记录（15 分钟一取）——失败不影响主轮询
        self.today_km: float | None = None
        self.today_trip_count: int | None = None
        self.last_trip: dict[str, Any] | None = None
        self._trip_ts: float = 0.0
        self._address_key: tuple[float, float] | None = None
        self._address_ts: float = 0.0
        self.device_name = device_name
        self.model_name = model_name
        self.plate = plate
        # 用户填写的签名密钥（来自 config entry，不在仓库里）
        self._sign_key = sign_key
        # 续期状态（refreshToken / 会话 token / JWT）——存在 /config/lynkco_auth.json
        self._auth_state = lynk_auth.load_state()
        jwt = self._auth_state.get("jwt") or ""
        if jwt and lynk_auth.jwt_exp(jwt) > time.time() + 300:
            self._token = jwt

    # ------------------------------------------------------------------ 凭证
    def _refresh_credentials(self) -> None:
        """Pick up a rotated JWT from the token file without a reload.

        The file is written by tools/re/lynk_auth.py, tools/re/lynk_token_pull.py
        --push, or the integration itself; keeping it external means the 7-day
        token can be replaced over SSH instead of via the config flow.
        """
        try:
            stat = os.stat(self._token_file)
        except OSError:
            return
        if stat.st_mtime <= self._token_mtime:
            return
        try:
            with open(self._token_file, encoding="utf-8") as fh:
                data = json.load(fh)
            token = (data.get("token") or "").strip()
            if not token:
                return
            self._token = token
            self._device_id = data.get("device_id", self._device_id) or self._device_id
            self._vehicle_identifier = (
                data.get("vehicle_identifier", self._vehicle_identifier) or self._vehicle_identifier
            )
            self._vehicle_series = data.get("vehicle_series", self._vehicle_series) or self._vehicle_series
            self._token_mtime = stat.st_mtime
            _LOGGER.info("lynkco: rotated credentials from %s", self._token_file)
        except (OSError, ValueError) as err:
            _LOGGER.warning("lynkco: cannot read %s: %s", self._token_file, err)

    async def _async_renew(self, force: bool = False) -> bool:
        """Renew the JWT in-process (refreshToken → accessCode → JWT)."""
        if not force and not lynk_auth.needs_renew(self._auth_state):
            return False
        try:
            jwt = await lynk_auth.renew(self._session, self._auth_state)
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            _LOGGER.warning("lynkco: token renewal failed: %s", err)
            return False
        if not jwt:
            return False
        self._token = jwt
        # 顺手把轮换后的 JWT 写回热加载文件，保持两条路径一致
        try:
            with open(self._token_file, "w", encoding="utf-8") as fh:
                json.dump({
                    "token": jwt,
                    "device_id": self._device_id,
                    "vehicle_identifier": self._vehicle_identifier,
                    "vehicle_series": self._vehicle_series,
                }, fh, ensure_ascii=False, indent=1)
            self._token_mtime = os.stat(self._token_file).st_mtime
        except OSError as err:
            _LOGGER.debug("lynkco: cannot write %s: %s", self._token_file, err)
        return True

    # ------------------------------------------------------------------- 轮询
    async def async_address(self, latitude: float, longitude: float) -> str | None:
        """逆地理编码（带缓存；失败不影响定位）。"""
        return await async_reverse_geocode(
            self.hass, self._geocode_provider, self._amap_key, latitude, longitude
        )

    @staticmethod
    def _decode(body: str) -> dict[str, Any]:
        """Parse a gateway response body, tolerating HTML/empty bodies."""
        try:
            payload = json.loads(body)
        except ValueError:
            return {}
        return payload if isinstance(payload, dict) else {}

    async def _async_fetch(self) -> tuple[int, str]:
        headers = build_headers(
            self._token,
            self._device_id,
            self._vehicle_identifier,
            self._vehicle_series,
            self._sign_key,
        )
        # The gateway validates every header it receives: aiohttp's default
        # `Accept: */*` (3 chars) trips "ACCEPT ... expected at least 16",
        # and extra headers would also change the signed header set.
        async with self._session.get(
            HOST + STATUS_PATH,
            headers=headers,
            skip_auto_headers=("Accept", "Accept-Encoding", "User-Agent", "Content-Type"),
            timeout=aiohttp.ClientTimeout(total=25),
        ) as resp:
            return resp.status, await resp.text()

    async def _async_update_data(self) -> dict[str, Any]:
        self._refresh_credentials()
        await self._async_renew()

        try:
            status, body = await self._async_fetch()
            payload = self._decode(body)

            if status == 401 or str(payload.get("code")) in _JWT_ERRORS:
                # token 被顶掉 / 过期：强制走一次续期再试
                if await self._async_renew(force=True):
                    status, body = await self._async_fetch()
                    payload = self._decode(body)
        except (aiohttp.ClientError, TimeoutError) as err:
            raise UpdateFailed(f"connection error: {err}") from err

        if status != 200:
            raise UpdateFailed(f"HTTP {status}: {body[:200]}")
        if not payload:
            raise UpdateFailed(f"not json: {body[:200]}")

        code = str(payload.get("code"))
        if code != "0":
            raise UpdateFailed(f"api code {code}: {str(payload.get('message'))[:200]}")

        data = payload.get("data") or {}
        self.last_ok_ts = time.time()
        await self._async_resolve_address(data)
        await self._async_refresh_trips()
        return data

    async def _async_refresh_trips(self) -> None:
        """按 _TRIP_INTERVAL 拉一次行程，算出「今日里程」和「最近一次行程」。

        任何异常都吞掉并只记 debug：行程接口失败**绝不能**让车况实体变 unavailable。
        """
        now = time.time()
        if now - self._trip_ts < _TRIP_INTERVAL:
            return

        today0_ms = int(dt_util.start_of_local_day().timestamp() * 1000)
        start_ms = today0_ms - _TRIP_WINDOW_DAYS * 86400 * 1000
        end_ms = int(now * 1000)
        try:
            trips = await lynk_auth.fetch_trips(
                self._session, self._token, self._device_id,
                self._vehicle_identifier, self._vehicle_series,
                start_ms, end_ms, page_size=20,
            )
        except Exception as err:  # noqa: BLE001 - 行程是附加功能，不阻断主流程
            _LOGGER.debug("lynkco: trips fetch failed: %s", err)
            return

        if trips is None:
            # 取失败：保留上一次的值，不把实体打成 unknown；
            # 且**不**更新 _trip_ts，让下次轮询（5 分钟）就能重试，而不是干等 15 分钟
            return
        self._trip_ts = now

        todays = [t for t in trips if (t.get("startTime") or 0) >= today0_ms]
        self.today_trip_count = len(todays)
        self.today_km = round(sum(float(t.get("traveledDistance") or 0) for t in todays), 1)
        if trips:
            self.last_trip = max(trips, key=lambda t: t.get("endTime") or 0)

    async def _async_resolve_address(self, data: dict[str, Any]) -> None:
        """坐标变化时做一次逆地理编码，结果缓存到 self.address 供传感器读取。"""
        pos = (data.get("basic") or {}).get("position") or {}
        try:
            lat = float(pos.get("latitude"))
            lon = float(pos.get("longitude"))
        except (TypeError, ValueError):
            return
        key = (round(lat, 3), round(lon, 3))
        now = time.time()
        # 坐标没变且刚才拉过（1 小时内）就不重复请求
        if key == self._address_key and now - self._address_ts < 3600:
            return
        self._address_key = key
        self._address_ts = now
        try:
            address = await self.async_address(lat, lon)
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            _LOGGER.debug("lynkco: reverse geocode failed: %s", err)
            return
        if address:
            self.address = address
