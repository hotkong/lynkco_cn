"""User-facing notice when the stored Lynk & Co login has expired."""

from __future__ import annotations

from homeassistant.components import persistent_notification
from homeassistant.core import HomeAssistant

from .const import DOMAIN

_NOTICE: dict[str, dict[str, object]] = {
    "zh": {
        "title": "领克车况需要重新授权",
        "expired": "“{name}”的登录会话已失效：{reason}。",
        "unknown": "服务端拒绝了续期请求（{code}）",
        "reasons": {
            "user-crowded-out": "手机 App 上手动登录，顶掉了 HA 用来续期的会话",
            "user_refresh_invalid_expired": "refreshToken 已过期（超过 30 天没用）",
            "user-login-invalid-expired": "会话 token 已失效",
            "missing-refresh-token": "本地已经没有可用的 refreshToken",
        },
        "guide": (
            "\n\n请重新登录：设置 → 设备与服务 → 领克 → 重新授权"
            "（或点「修复」里的提示），输入手机号和短信验证码。\n"
            "注意：在 HA 里重新登录会顶掉手机 App 的续期会话；手机 App 还能用"
            "当前 token 最多 7 天，之后也需要重新登录。平时别在手机上手动退出或"
            "重登，两边就能长期共存。"
        ),
    },
    "en": {
        "title": "Lynk & Co: re-authentication required",
        "expired": "The login session for “{name}” is no longer valid: {reason}.",
        "unknown": "The server rejected the renewal request ({code})",
        "reasons": {
            "user-crowded-out": "a manual sign-in on the phone app replaced HA's renewal session",
            "user_refresh_invalid_expired": "the refreshToken expired (unused for over 30 days)",
            "user-login-invalid-expired": "the session token is no longer valid",
            "missing-refresh-token": "no refreshToken is stored locally",
        },
        "guide": (
            "\n\nRe-authenticate: Settings → Devices & Services → Lynk & Co → "
            "Re-authenticate (or open the Repairs prompt), then enter your phone "
            "number and the SMS code.\n"
            "Note: signing in here replaces the phone app's renewal session; the phone "
            "app keeps working on its current token for at most 7 days, then also has "
            "to sign in again. Avoid manually signing out/in on the phone so both can "
            "keep working."
        ),
    },
}


def reauth_notification_id(entry_id: str) -> str:
    return f"{DOMAIN}_reauth_{entry_id}"


def _notice(hass: HomeAssistant) -> dict[str, object]:
    language = str(getattr(hass.config, "language", "") or "").lower()
    return _NOTICE["zh" if language.startswith("zh") else "en"]


def async_notify_reauth(
    hass: HomeAssistant, entry_id: str, entry_title: str, code: str
) -> None:
    """Show a persistent notification asking the user to sign in again."""
    texts = _notice(hass)
    reasons = texts["reasons"]
    reason = (
        reasons.get(code)
        if isinstance(reasons, dict) and reasons.get(code)
        else str(texts["unknown"]).format(code=code)
    )
    message = str(texts["expired"]).format(name=entry_title, reason=reason)
    persistent_notification.async_create(
        hass,
        message + str(texts["guide"]),
        title=str(texts["title"]),
        notification_id=reauth_notification_id(entry_id),
    )


def async_dismiss_reauth(hass: HomeAssistant, entry_id: str) -> None:
    """Clear the notice once the entry is healthy again / removed."""
    persistent_notification.async_dismiss(hass, reauth_notification_id(entry_id))
