"""Qalqon Mini App: Telegram initData verification and the JSON API behind webapp.html.

Every API call carries the raw Telegram ``initData`` string in the ``X-Telegram-Init-Data``
header. It is verified with the bot token (HMAC-SHA256, as Telegram documents) and the
user id inside it is the only identity the API trusts: one owner can never read or change
another owner's settings, history or reports.

The bot-specific work (reading settings, history, reports, scanning) lives behind a small
``backend`` object built in main.py, so this module stays testable without Telegram.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl

from aiohttp import web

from common import InteractionLimiter, TelegramAPIError, TelegramTemporaryError

log = logging.getLogger("telegram_himoya")

PAGE_PATH = "/app"
API_PREFIX = "/app/api/"
MAX_INIT_DATA = 8192
MAX_BODY = 8192
INIT_DATA_TTL = 24 * 3600
SETTING_KEYS = ("auto", "warning", "history", "weekly", "stranger")
GROUP_MODES = ("all", "suspicious", "off")
CHECKUP_SELF = ("twofa", "email", "sessions")
CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline' https://telegram.org; style-src 'unsafe-inline'; "
       "connect-src 'self'; img-src 'self' blob: data:; frame-ancestors https://web.telegram.org https://*.telegram.org; "
       "base-uri 'none'; form-action 'none'")


class InitDataError(ValueError):
    pass


class UserError(Exception):
    """A refusal whose (already translated) message the app shows as-is."""


class NotConnected(Exception):
    """The action needs a Telegram Business connection (or durable storage) the owner lacks."""


def verify_init_data(raw: str, bot_token: str, now: float | None = None, max_age: int = INIT_DATA_TTL) -> dict[str, Any]:
    """Return the Telegram user from signed Mini App initData, or raise InitDataError."""
    if not bot_token or not isinstance(raw, str) or not raw or len(raw) > MAX_INIT_DATA:
        raise InitDataError("missing")
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True, max_num_fields=40)
    except ValueError:
        raise InitDataError("malformed") from None
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise InitDataError("duplicate field")
    signature = fields.pop("hash", "")
    if not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise InitDataError("hash")
    check = "\n".join(f"{key}={value}" for key, value in sorted(fields.items()))
    secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise InitDataError("signature")
    try:
        age = (now if now is not None else time.time()) - int(fields.get("auth_date", ""))
        user = json.loads(fields["user"])
    except (KeyError, ValueError, TypeError):
        raise InitDataError("fields") from None
    if not -60 <= age <= max_age:
        raise InitDataError("expired")
    if not isinstance(user, dict) or type(user.get("id")) is not int or user["id"] <= 0:
        raise InitDataError("user")
    return user


def _json_error(status: int, code: str, message: str = "", **extra: Any) -> web.Response:
    return web.json_response({"error": code, "message": message, **extra}, status=status)


def register(app: web.Application, backend: Any, bot_token: str, page: Path) -> None:
    """Serve the Mini App page and its API on ``app``."""
    api_limit = InteractionLimiter(capacity=90, period=60)
    scan_limit = InteractionLimiter(capacity=20, period=60)
    recovery_limit = InteractionLimiter(capacity=12, period=60)
    media_limit = InteractionLimiter(capacity=120, period=60)

    async def serve_page(_: web.Request) -> web.StreamResponse:
        return web.FileResponse(page, headers={
            "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": CSP})

    async def read_json(request: web.Request) -> dict[str, Any]:
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        if request.content_length is not None and request.content_length > MAX_BODY:
            raise web.HTTPRequestEntityTooLarge(max_size=MAX_BODY, actual_size=request.content_length)
        raw = await request.content.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise web.HTTPRequestEntityTooLarge(max_size=MAX_BODY, actual_size=len(raw))
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            raise web.HTTPBadRequest() from None
        if not isinstance(body, dict):
            raise web.HTTPBadRequest()
        return body

    def endpoint(handler: Callable[..., Awaitable[Any]], *, gated: bool = True,
                 limiter: InteractionLimiter | None = None) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
        async def wrapped(request: web.Request) -> web.StreamResponse:
            try:
                user = verify_init_data(request.headers.get("X-Telegram-Init-Data", ""), bot_token)
            except InitDataError:
                return _json_error(401, "auth", "reopen")
            owner = int(user["id"])
            if not (limiter or api_limit).allow(("app", owner)):
                return web.json_response({"error": "rate"}, status=429, headers={"Retry-After": "5"})
            backend.hint_language(owner, user.get("language_code"))
            try:
                if gated:
                    state = await backend.subscription(owner)
                    if state != "member":
                        return _json_error(403, "subscribe", channel=backend.channel_url, state=state)
                result = await handler(request, owner, user)
            except web.HTTPException:
                raise
            except NotConnected as exc:
                return _json_error(409, "not_connected", str(exc))
            except UserError as exc:
                return _json_error(422, "user", str(exc))
            except TelegramTemporaryError as exc:
                log.warning("Mini App: temporary failure (%s)", type(exc).__name__)
                return _json_error(503, "unavailable")
            except (TelegramAPIError, KeyError, TypeError, ValueError) as exc:
                log.warning("Mini App: request rejected (%s)", type(exc).__name__)
                return _json_error(400, "bad_request")
            if isinstance(result, web.StreamResponse):
                return result
            return web.json_response(result)
        return wrapped

    async def get_state(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        subscription = await backend.subscription(owner)
        state = {"subscription": subscription, "channel": backend.channel_url,
                 "lang": backend.language(owner), "first_name": str(user.get("first_name") or "")[:64]}
        if subscription == "member":
            state.update(await backend.state(owner))
        return state

    async def put_setting(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        key, enabled = body.get("key"), body.get("enabled")
        if key not in SETTING_KEYS or type(enabled) is not bool:
            raise ValueError("setting")
        # Switching history off (which also wipes it) stays available without the channel gate.
        if not (key == "history" and not enabled):
            state = await backend.subscription(owner)
            if state != "member":
                return _json_error(403, "subscribe", channel=backend.channel_url, state=state)
        await backend.set_setting(owner, key, enabled)
        return await backend.state(owner) if await backend.subscription(owner) == "member" else {"ok": True}

    async def put_language(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        if body.get("lang") not in ("uz", "ru"):
            raise ValueError("lang")
        backend.set_language(owner, body["lang"])
        return {"lang": body["lang"]}

    async def get_history(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        return await backend.history(owner)

    async def delete_history(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        await backend.clear_history(owner)
        return {"ok": True}

    async def get_media(request: web.Request, owner: int, user: dict[str, Any]) -> web.StreamResponse:
        token = request.match_info["token"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", token):
            raise web.HTTPNotFound()
        body, mime = await backend.media(owner, token)
        return web.Response(body=body, content_type=mime, headers={"Cache-Control": "private, no-store"})

    async def get_avatar(request: web.Request, owner: int, user: dict[str, Any]) -> web.StreamResponse:
        raw = request.match_info["chat_id"]
        if not re.fullmatch(r"[1-9][0-9]{0,19}", raw):
            raise web.HTTPNotFound()
        body, mime = await backend.avatar(owner, int(raw))
        return web.Response(body=body, content_type=mime, headers={"Cache-Control": "private, max-age=3600"})

    async def get_report(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        days = 30 if request.query.get("days") == "30" else 7
        return await backend.report(owner, days)

    async def post_scan(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        text = body.get("text")
        if not isinstance(text, str) or not text.strip() or len(text) > 4096:
            raise ValueError("text")
        return await backend.scan(owner, text)

    async def get_groups(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        return {"groups": await backend.groups(owner)}

    async def put_group(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        chat_id, mode = body.get("chat_id"), body.get("mode")
        if type(chat_id) is not int or mode not in GROUP_MODES:
            raise ValueError("group")
        if not await backend.set_group_mode(owner, chat_id, mode):
            return _json_error(403, "not_admin")
        return {"groups": await backend.groups(owner)}

    def chat_id(value: Any) -> int:
        if type(value) is not int or abs(value) > 10**15:
            raise ValueError("chat")
        return value

    def short_text(value: Any, limit: int) -> str:
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError("text")
        return value.strip()

    # Channel/group recovery is open without the channel gate: a person locked out of a
    # hijacked chat must never be blocked by a subscription check.
    async def get_recovery(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        return await backend.recovery_list(owner)

    async def post_recovery(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        action = body.get("action")
        if action == "connect":
            if body.get("mode") not in ("basic", "full"):
                raise ValueError("mode")
            return await backend.recovery_connect(owner, short_text(body.get("chat"), 128), body["mode"])
        if action == "restore":
            return await backend.recovery_restore(owner, chat_id(body.get("chat")), short_text(body.get("code"), 128))
        if action in ("backup_create", "backup_revoke"):
            return await backend.recovery_backup(owner, chat_id(body.get("chat")), action == "backup_create")
        if action == "use_backup":
            return await backend.recovery_use_backup(owner, short_text(body.get("key"), 128))
        if action == "picker":
            return await backend.recovery_picker(owner)
        if action == "pdf":
            return await backend.recovery_pdf(owner, body.get("kind"), short_text(body.get("title", "Qalqon"), 80), short_text(body.get("secret"), 128))
        raise ValueError("action")

    app.router.add_get(PAGE_PATH, serve_page)
    app.router.add_get(API_PREFIX + "recovery", endpoint(get_recovery, gated=False))
    app.router.add_post(API_PREFIX + "recovery", endpoint(post_recovery, gated=False, limiter=recovery_limit))
    app.router.add_get(API_PREFIX + "state", endpoint(get_state, gated=False))
    app.router.add_put(API_PREFIX + "settings", endpoint(put_setting, gated=False))
    app.router.add_put(API_PREFIX + "lang", endpoint(put_language, gated=False))
    app.router.add_get(API_PREFIX + "history", endpoint(get_history))
    app.router.add_delete(API_PREFIX + "history", endpoint(delete_history, gated=False))
    app.router.add_get(API_PREFIX + "media/{token}", endpoint(get_media, limiter=media_limit))
    app.router.add_get(API_PREFIX + "avatar/{chat_id}", endpoint(get_avatar, limiter=media_limit))
    app.router.add_get(API_PREFIX + "report", endpoint(get_report))
    app.router.add_post(API_PREFIX + "scan", endpoint(post_scan, limiter=scan_limit))
    async def get_checkup(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        return await backend.checkup(owner)

    async def put_checkup(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        if body.get("item") not in CHECKUP_SELF or type(body.get("done")) is not bool:
            raise ValueError("checkup")
        return await backend.set_checkup(owner, body["item"], body["done"])

    async def get_trusted(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        return await backend.trusted(owner)

    async def post_trusted(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        if body.get("action") == "remove":
            return await backend.clear_trusted(owner)
        if body.get("action") == "add":
            return await backend.set_trusted(owner, chat_id(body.get("contact")))
        if body.get("action") == "picker":
            return await backend.trusted_picker(owner)
        raise ValueError("action")

    app.router.add_get(API_PREFIX + "groups", endpoint(get_groups))
    app.router.add_put(API_PREFIX + "groups", endpoint(put_group))
    app.router.add_get(API_PREFIX + "checkup", endpoint(get_checkup))
    app.router.add_put(API_PREFIX + "checkup", endpoint(put_checkup))
    async def get_links(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        return await backend.links(owner)

    async def post_links(request: web.Request, owner: int, user: dict[str, Any]) -> dict[str, Any]:
        body = await read_json(request)
        action, domain = body.get("action"), body.get("domain")
        if action not in {"add", "remove"} or not isinstance(domain, str) or not 0 < len(domain) <= 300:
            raise ValueError("links")
        return await backend.links_action(owner, action, domain)

    app.router.add_get(API_PREFIX + "links", endpoint(get_links))
    app.router.add_post(API_PREFIX + "links", endpoint(post_links))
    app.router.add_get(API_PREFIX + "trusted", endpoint(get_trusted))
    app.router.add_post(API_PREFIX + "trusted", endpoint(post_trusted, limiter=recovery_limit))
