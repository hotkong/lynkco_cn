"""Optional reverse geocoding for the vehicle position (WGS-84).

Ported from the `huawei_find` integration: the car API only returns raw
WGS-84 coordinates, so a readable address comes from a third-party service.

Providers (selectable in the integration options):
    - amap  AMap/Gaode web service, needs a key, best CN coverage (GCJ-02 input)
    - osm   OpenStreetMap Nominatim, no key, coarser CN coverage
    - auto  AMap (if key) → OSM
    - none  disabled

Results are cached by rounded coordinates, and OSM calls are serialised to
respect the Nominatim usage policy (max 1 request/second).
"""

from __future__ import annotations

import asyncio
import logging
import math
import time

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

_LOGGER = logging.getLogger(__name__)

AMAP_URL = "https://restapi.amap.com/v3/geocode/regeo"
OSM_URL = "https://nominatim.openstreetmap.org/reverse"
USER_AGENT = "HomeAssistant-lynkco_cn/1.0"

_TIMEOUT = aiohttp.ClientTimeout(total=15)
_CACHE_TTL = 6 * 3600
_CACHE_MAX = 128
_OSM_MIN_INTERVAL = 1.1

_OSM_LOCK = asyncio.Lock()
_osm_last_request = 0.0
_CACHE: dict[tuple[str, str], tuple[str, float]] = {}


def _out_of_china(lat: float, lng: float) -> bool:
    return not (73.66 < lng < 135.05 and 3.86 < lat < 53.55)


def _transform_lat(x: float, y: float) -> float:
    ret = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * math.sqrt(abs(x))
    ret += (20.0 * math.sin(6.0 * x * math.pi) + 20.0 * math.sin(2.0 * x * math.pi)) * 2.0 / 3.0
    ret += (20.0 * math.sin(y * math.pi) + 40.0 * math.sin(y / 3.0 * math.pi)) * 2.0 / 3.0
    ret += (160.0 * math.sin(y / 12.0 * math.pi) + 320 * math.sin(y * math.pi / 30.0)) * 2.0 / 3.0
    return ret


def _transform_lng(x: float, y: float) -> float:
    ret = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * math.sqrt(abs(x))
    ret += (20.0 * math.sin(6.0 * x * math.pi) + 20.0 * math.sin(2.0 * x * math.pi)) * 2.0 / 3.0
    ret += (20.0 * math.sin(x * math.pi) + 40.0 * math.sin(x / 3.0 * math.pi)) * 2.0 / 3.0
    ret += (150.0 * math.sin(x / 12.0 * math.pi) + 300.0 * math.sin(x / 30.0 * math.pi)) * 2.0 / 3.0
    return ret


def wgs84_to_gcj02(lng: float, lat: float) -> tuple[float, float]:
    """WGS-84 → GCJ-02 (the datum AMap expects). Returns (lng, lat)."""
    if _out_of_china(lat, lng):
        return lng, lat
    a = 6378245.0
    ee = 0.00669342162296594323
    dlat = _transform_lat(lng - 105.0, lat - 35.0)
    dlng = _transform_lng(lng - 105.0, lat - 35.0)
    radlat = lat / 180.0 * math.pi
    magic = math.sin(radlat)
    magic = 1 - ee * magic * magic
    sqrtmagic = math.sqrt(magic)
    dlat = (dlat * 180.0) / ((a * (1 - ee)) / (magic * sqrtmagic) * math.pi)
    dlng = (dlng * 180.0) / (a / sqrtmagic * math.cos(radlat) * math.pi)
    return lng + dlng, lat + dlat


async def async_reverse_geocode(
    hass: HomeAssistant,
    provider: str,
    api_key: str,
    latitude: float,
    longitude: float,
) -> str | None:
    """Return a readable address, or None (never blocks the location update)."""
    if provider in ("", "none") or latitude is None or longitude is None:
        return None
    if provider == "amap" and not api_key:
        return None

    key = (provider, f"{latitude:.3f},{longitude:.3f}")
    cached = _CACHE.get(key)
    if cached and time.monotonic() - cached[1] < _CACHE_TTL:
        return cached[0]

    chain = [provider]
    if provider == "auto":
        chain = (["amap"] if api_key else []) + ["osm"]

    for candidate in chain:
        address = await _query(hass, candidate, api_key, latitude, longitude)
        if address:
            _CACHE[key] = (address, time.monotonic())
            while len(_CACHE) > _CACHE_MAX:
                _CACHE.pop(next(iter(_CACHE)))
            return address
    return None


async def _query(hass: HomeAssistant, provider: str, api_key: str,
                 lat: float, lng: float) -> str | None:
    if provider == "amap":
        return await _amap(hass, api_key, lat, lng)
    if provider == "osm":
        return await _osm(hass, lat, lng)
    return None


async def _amap(hass: HomeAssistant, api_key: str, lat: float, lng: float) -> str | None:
    gcj_lng, gcj_lat = wgs84_to_gcj02(lng, lat)
    params = {
        "key": api_key,
        "location": f"{gcj_lng:.6f},{gcj_lat:.6f}",  # AMap wants lng,lat
        "extensions": "base",
        "radius": 200,
    }
    try:
        async with async_get_clientsession(hass).get(
            AMAP_URL, params=params, timeout=_TIMEOUT
        ) as resp:
            data = await resp.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, ValueError) as err:
        _LOGGER.debug("lynkco: AMap geocode failed: %s", err)
        return None
    if not isinstance(data, dict) or str(data.get("status")) != "1":
        return None
    address = (data.get("regeocode") or {}).get("formatted_address")
    return None if isinstance(address, list) else (address or None)


async def _osm(hass: HomeAssistant, lat: float, lng: float) -> str | None:
    global _osm_last_request
    params = {
        "format": "jsonv2",
        "lat": f"{lat:.6f}",
        "lon": f"{lng:.6f}",
        "zoom": 18,
        "accept-language": "zh-CN,zh,en",
    }
    async with _OSM_LOCK:
        wait = _OSM_MIN_INTERVAL - (time.monotonic() - _osm_last_request)
        if wait > 0:
            await asyncio.sleep(wait)
        _osm_last_request = time.monotonic()
        try:
            async with async_get_clientsession(hass).get(
                OSM_URL, params=params, headers={"User-Agent": USER_AGENT}, timeout=_TIMEOUT
            ) as resp:
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            _LOGGER.debug("lynkco: OSM geocode failed: %s", err)
            return None
    if not isinstance(data, dict) or "error" in data:
        return None
    return data.get("display_name") or None
