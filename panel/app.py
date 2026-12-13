import base64
import calendar
import hashlib
import html
import json
import os
import re
import secrets
import sqlite3
import time
import asyncio
from contextlib import closing, contextmanager, asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit, unquote
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request, BackgroundTasks
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .profiles import parse_profiles, vless_link
from .sources import background_source_refresher, sync_host_source
from .harvester import harvester as harvester_module
from .security import check_password


RENEWAL_LINK = (
    "ss://" + base64.urlsafe_b64encode(b"aes-128-gcm:renewal-only").decode().rstrip("=")
    + "@192.0.2.1:1#" + quote("продлите подписку", safe="")
)


class LoginInput(BaseModel):
    username: str
    password: str


class ImportInput(BaseModel):
    text: str = Field(min_length=2, max_length=2_000_000)


class HostPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    enabled: bool | None = None


ALLOWED_REFRESH_INTERVALS = (15, 30, 60, 120, 360, 720, 1440)


class SourceCreateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=2, max_length=2000)
    refresh_interval_minutes: int = Field(default=60)

    @field_validator("refresh_interval_minutes")
    @classmethod
    def validate_interval(cls, v: int) -> int:
        if v not in ALLOWED_REFRESH_INTERVALS:
            raise ValueError(f"Интервал должен быть одним из: {', '.join(map(str, ALLOWED_REFRESH_INTERVALS))} минут")
        return v


class SourceUpdateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = Field(default=None, min_length=2, max_length=2000)
    refresh_interval_minutes: int | None = Field(default=None)
    enabled: bool | None = None

    @field_validator("refresh_interval_minutes")
    @classmethod
    def validate_interval(cls, v: int | None) -> int | None:
        if v is not None and v not in ALLOWED_REFRESH_INTERVALS:
            raise ValueError(f"Интервал должен быть одним из: {', '.join(map(str, ALLOWED_REFRESH_INTERVALS))} минут")
        return v


class SubscriberInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    title: str = Field(default="RuGlobalNet 🇷🇺", max_length=120)
    expires_at: datetime | None = None
    traffic_limit_gb: int | None = Field(default=None, gt=0, le=1_000_000)
    device_limit: int | None = Field(default=None, gt=0, le=100)


class SubscriberPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    title: str | None = Field(default=None, max_length=120)
    enabled: bool | None = None
    expires_at: datetime | None = None
    traffic_limit_gb: int | None = Field(default=None, gt=0, le=1_000_000)
    device_limit: int | None = Field(default=None, gt=0, le=100)


class AppearanceInput(BaseModel):
    title: str = Field(min_length=1, max_length=25)
    support_url: str | None = None


class BotSettingsInput(BaseModel):
    enabled: bool
    bot_token: str | None = None
    merchant_id: str | None = None
    merchant_secret: str | None = None
    admin_telegram_id: int | None = Field(default=None, gt=0)
    offer_url: str | None = None
    tutorial_text: str = Field(default="", max_length=4000)
    prices: dict[str, int] = Field(default_factory=dict)
    default_device_limit: int | None = Field(default=None, gt=0, le=100)


class HarvesterSettingsInput(BaseModel):
    enabled: bool = False
    interval_minutes: int = Field(default=60, ge=15, le=1440)


class ApiKeyInput(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class UsageInput(BaseModel):
    used_bytes: int = Field(ge=0, le=2**63 - 1)
    period_start: str = Field(min_length=1)


def monthly_period_start(created: datetime, now: datetime) -> datetime:
    if now < created:
        return created
    month_index = now.year * 12 + now.month - 1
    while True:
        year, month_zero = divmod(month_index, 12)
        month = month_zero + 1
        day = min(created.day, calendar.monthrange(year, month)[1])
        candidate = created.replace(year=year, month=month, day=day)
        if candidate <= now:
            return candidate
        month_index -= 1


def create_app(db_path: Path, admin_user: str, admin_password_hash: str, secret_admin_path: str = None) -> FastAPI:
    if not secret_admin_path:
        secret_admin_path = os.getenv("SECRET_ADMIN_PATH", "admin")
    secret_admin_path = secret_admin_path.strip("/") or "admin"
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if not db_path.exists():
        db_path.touch(mode=0o600)
    with closing(sqlite3.connect(db_path)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS host_sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                refresh_interval_minutes INTEGER NOT NULL DEFAULT 60,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_refreshed_at TEXT,
                last_status TEXT,
                hosts_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                address TEXT NOT NULL,
                port INTEGER NOT NULL,
                network TEXT NOT NULL,
                security TEXT NOT NULL,
                link TEXT NOT NULL,
                source_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                source_id INTEGER REFERENCES host_sources(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS subscribers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                token TEXT NOT NULL UNIQUE,
                expires_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panel_settings (
                id INTEGER PRIMARY KEY CHECK (id=1),
                title TEXT NOT NULL DEFAULT 'RuGlobalNet',
                support_url TEXT
            );
            CREATE TABLE IF NOT EXISTS bot_settings (
                id INTEGER PRIMARY KEY CHECK (id=1),
                enabled INTEGER NOT NULL DEFAULT 0,
                bot_token TEXT,
                merchant_id TEXT,
                merchant_secret TEXT,
                admin_telegram_id INTEGER,
                offer_url TEXT,
                tutorial_text TEXT NOT NULL DEFAULT '',
                prices_json TEXT NOT NULL DEFAULT '{}'
                ,default_device_limit INTEGER
            );
            CREATE TABLE IF NOT EXISTS subscriber_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subscriber_id INTEGER NOT NULL REFERENCES subscribers(id) ON DELETE CASCADE,
                hwid_hash TEXT NOT NULL,
                label TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                UNIQUE(subscriber_id, hwid_hash)
            );
            CREATE TABLE IF NOT EXISTS bot_users (
                telegram_id INTEGER PRIMARY KEY,
                subscriber_id INTEGER REFERENCES subscribers(id) ON DELETE SET NULL,
                trial_used INTEGER NOT NULL DEFAULT 0,
                notices_enabled INTEGER NOT NULL DEFAULT 1,
                last_notice TEXT
            );
            CREATE TABLE IF NOT EXISTS bot_orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                telegram_id INTEGER NOT NULL,
                plan_key TEXT NOT NULL,
                amount INTEGER NOT NULL,
                currency TEXT NOT NULL DEFAULT 'RUB',
                transaction_id TEXT UNIQUE,
                payment_url TEXT,
                promo_code TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                fulfilled_at TEXT
            );
            CREATE TABLE IF NOT EXISTS bot_promos (
                code TEXT PRIMARY KEY,
                discount_percent INTEGER NOT NULL,
                max_uses INTEGER,
                uses INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT
            );
            CREATE TABLE IF NOT EXISTS harvester_settings (
                id INTEGER PRIMARY KEY CHECK (id=1),
                enabled INTEGER NOT NULL DEFAULT 0,
                interval_minutes INTEGER NOT NULL DEFAULT 60,
                last_run TEXT
            );
        """)
        hosts_columns = {row[1] for row in db.execute("PRAGMA table_info(hosts)")}
        if "source_id" not in hosts_columns:
            db.execute("ALTER TABLE hosts ADD COLUMN source_id INTEGER REFERENCES host_sources(id) ON DELETE CASCADE")
        columns = {row[1] for row in db.execute("PRAGMA table_info(subscribers)")}
        for name, definition in (
            ("title", "TEXT NOT NULL DEFAULT 'RuGlobalNet'"),
            ("support_url", "TEXT"),
            ("traffic_limit_gb", "INTEGER"),
            ("used_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("usage_period_start", "TEXT"),
            ("device_limit", "INTEGER"),
        ):
            if name not in columns:
                db.execute(f"ALTER TABLE subscribers ADD COLUMN {name} {definition}")
        db.execute("INSERT OR IGNORE INTO panel_settings(id,title) VALUES (1,'RuGlobalNet')")
        db.execute("INSERT OR IGNORE INTO bot_settings(id) VALUES (1)")
        db.execute("INSERT OR IGNORE INTO harvester_settings(id, enabled, interval_minutes) VALUES (1, 0, 60)")
        bot_columns = {row[1] for row in db.execute("PRAGMA table_info(bot_settings)")}
        if "default_device_limit" not in bot_columns:
            db.execute("ALTER TABLE bot_settings ADD COLUMN default_device_limit INTEGER")
        db.commit()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop_event = asyncio.Event()
        task = asyncio.create_task(background_source_refresher(db_path, stop_event))
        h_task = asyncio.create_task(_harvester_scheduler_loop(db_path, stop_event))
        yield
        stop_event.set()
        await task
        await h_task

    async def _harvester_scheduler_loop(db_path, stop_event):
        """Background task that periodically runs the harvester based on saved settings."""
        while not stop_event.is_set():
            with closing(sqlite3.connect(db_path)) as db:
                db.row_factory = sqlite3.Row
                row = dict(db.execute("SELECT * FROM harvester_settings WHERE id=1").fetchone())
            if row["enabled"]:
                try:
                    await asyncio.to_thread(_run_harvester_task)
                except Exception:
                    pass
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=row["interval_minutes"] * 60 if row["enabled"] else 300)
            except asyncio.TimeoutError:
                pass

    app = FastAPI(title="RuGlobalNet API", version="1.2.0", docs_url="/api/docs", openapi_url="/api/openapi.json", lifespan=lifespan)

    @app.middleware("http")
    async def privacy_headers(request, call_next):
        response = await call_next(request)
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/v1/") or request.url.path.startswith("/sub/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # Mount static assets
    app.mount("/static", StaticFiles(directory=str(harvester_module.PANEL_DIR / "static")), name="static")

    @contextmanager
    def connect():
        with closing(sqlite3.connect(db_path)) as db:
            db.row_factory = sqlite3.Row
            with db:
                yield db

    def current_subscriber(db, row):
        subscriber = dict(row)
        period = monthly_period_start(datetime.fromisoformat(subscriber["created_at"]), datetime.now(timezone.utc)).isoformat()
        if subscriber["usage_period_start"] != period:
            db.execute("UPDATE subscribers SET used_bytes=0, usage_period_start=? WHERE id=?", (period, subscriber["id"]))
            subscriber["used_bytes"] = 0
            subscriber["usage_period_start"] = period
        return subscriber

    def require_admin(authorization: str | None = Header(default=None)):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Требуется токен администратора")
        token_hash = hashlib.sha256(authorization[7:].encode()).hexdigest()
        with connect() as db:
            found = db.execute("SELECT 1 FROM sessions WHERE token_hash=? AND expires_at>?", (token_hash, int(time.time()))).fetchone()
        if not found:
            raise HTTPException(401, "Сессия истекла или недействительна")
        return token_hash

    def require_subscriber_access(authorization: str | None = Header(default=None)):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Требуется токен администратора или API-ключ")
        token_hash = hashlib.sha256(authorization[7:].encode()).hexdigest()
        with connect() as db:
            session = db.execute("SELECT 1 FROM sessions WHERE token_hash=? AND expires_at>?", (token_hash, int(time.time()))).fetchone()
            api_key = db.execute("SELECT 1 FROM api_keys WHERE token_hash=?", (token_hash,)).fetchone()
        if not session and not api_key:
            raise HTTPException(401, "Недействительный токен или API-ключ")
        return token_hash

    def get_host(host_id: int):
        with connect() as db:
            row = db.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Хост не найден")
        return dict(row)

    def get_subscriber(subscriber_id: int):
        with connect() as db:
            row = db.execute("SELECT * FROM subscribers WHERE id=?", (subscriber_id,)).fetchone()
            if row:
                return current_subscriber(db, row)
        if not row:
            raise HTTPException(404, "Подписчик не найден")

    def valid_expiry(value: datetime | None):
        if value is None:
            return None
        if value.tzinfo is None:
            raise HTTPException(422, "Укажите часовой пояс в expires_at, например Z")
        return value.astimezone(timezone.utc).isoformat()

    def valid_support_url(value: str | None):
        if value is None or not value.strip():
            return None
        value = value.strip()
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
        except ValueError:
            raise HTTPException(422, "Неверная ссылка поддержки") from None
        if parsed.scheme not in ("http", "https") or not hostname or any(ord(ch) < 33 for ch in value):
            raise HTTPException(422, "Укажите ссылку поддержки с http:// или https://")
        return value

    def subscriber_response(subscriber: dict, request: Request):
        with connect() as db:
            settings = dict(db.execute("SELECT title,support_url FROM panel_settings WHERE id=1").fetchone())
        return {**subscriber, **settings, "subscription_url": str(request.url_for("subscription", token=subscriber["token"]))}

    def panel_settings():
        with connect() as db:
            return dict(db.execute("SELECT title,support_url FROM panel_settings WHERE id=1").fetchone())

    @app.get("/", include_in_schema=False)
    def index():
        cam_dir = Path(__file__).parent / "static" / "camouflage"
        target = cam_dir / "index.html" if (cam_dir / "index.html").is_file() else cam_dir / "index.htm"
        return FileResponse(target, media_type="text/html; charset=utf-8")

    @app.get("/css2", include_in_schema=False)
    def camouflage_css2():
        file_path = Path(__file__).parent / "static" / "camouflage" / "css2"
        if file_path.is_file():
            return FileResponse(file_path, media_type="text/css; charset=utf-8")
        raise HTTPException(404)

    @app.get("/s/{path:path}", include_in_schema=False)
    def camouflage_static(path: str):
        file_path = (Path(__file__).parent / "static" / "camouflage" / "s" / path).resolve()
        base_dir = (Path(__file__).parent / "static" / "camouflage" / "s").resolve()
        if not file_path.is_file() or not str(file_path).startswith(str(base_dir)):
            raise HTTPException(404)
        return FileResponse(file_path)

    @app.get(f"/{secret_admin_path}", include_in_schema=False)
    @app.get(f"/{secret_admin_path}/", include_in_schema=False)
    def admin_panel():
        return FileResponse(Path(__file__).parent / "static" / "index.html", media_type="text/html; charset=utf-8")

    @app.get("/assets/{filename}", include_in_schema=False)
    def asset(filename: str):
        if filename not in ("app.js", "style.css"):
            raise HTTPException(404)
        return FileResponse(Path(__file__).parent / "static" / filename)

    @app.get("/health", include_in_schema=False)
    def health():
        return {"ok": True}

    @app.post("/api/v1/auth/login")
    def login(body: LoginInput):
        if not (secrets.compare_digest(body.username, admin_user) and check_password(body.password, admin_password_hash)):
            raise HTTPException(401, "Неверный логин или пароль")
        token = secrets.token_urlsafe(32)
        expires_at = int(time.time()) + 12 * 3600
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE expires_at<=?", (int(time.time()),))
            db.execute("INSERT INTO sessions(token_hash, expires_at) VALUES (?,?)", (hashlib.sha256(token.encode()).hexdigest(), expires_at))
        return {"token": token, "expires_at": expires_at}

    @app.post("/api/v1/auth/logout", status_code=204)
    def logout(token_hash: str = Depends(require_admin)):
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    @app.get("/api/v1/api-keys")
    def list_api_keys(_: str = Depends(require_admin)):
        with connect() as db:
            rows = db.execute("SELECT id,name,created_at FROM api_keys ORDER BY id DESC").fetchall()
        return {"api_keys": [dict(row) for row in rows]}

    @app.post("/api/v1/api-keys", status_code=201)
    def create_api_key(body: ApiKeyInput, _: str = Depends(require_admin)):
        name = body.name.strip()
        if not name:
            raise HTTPException(422, "Название ключа не может быть пустым")
        key = "ok_" + secrets.token_urlsafe(32)
        with connect() as db:
            cursor = db.execute("INSERT INTO api_keys(name,token_hash,created_at) VALUES (?,?,?)",
                                (name, hashlib.sha256(key.encode()).hexdigest(), datetime.now(timezone.utc).isoformat()))
            key_id = cursor.lastrowid
        return {"id": key_id, "name": name, "key": key}

    @app.delete("/api/v1/api-keys/{key_id}", status_code=204)
    def delete_api_key(key_id: int, _: str = Depends(require_admin)):
        with connect() as db:
            cursor = db.execute("DELETE FROM api_keys WHERE id=?", (key_id,))
            if not cursor.rowcount:
                raise HTTPException(404, "API-ключ не найден")

    @app.get("/api/v1/appearance")
    def get_appearance(_: str = Depends(require_admin)):
        return panel_settings()

    @app.put("/api/v1/appearance")
    def put_appearance(body: AppearanceInput, _: str = Depends(require_admin)):
        title = body.title.strip()
        if not title:
            raise HTTPException(422, "Укажите название подписки")
        support = valid_support_url(body.support_url)
        with connect() as db:
            db.execute("UPDATE panel_settings SET title=?,support_url=? WHERE id=1", (title, support))
        return panel_settings()

    @app.get("/api/v1/bot-settings")
    def get_bot_settings(_: str = Depends(require_admin)):
        with connect() as db:
            row = dict(db.execute("SELECT * FROM bot_settings WHERE id=1").fetchone())
        return {"enabled": bool(row["enabled"]), "bot_token_configured": bool(row["bot_token"]),
                "merchant_id_configured": bool(row["merchant_id"]),
                "merchant_secret_configured": bool(row["merchant_secret"]),
                "admin_telegram_id": row["admin_telegram_id"], "offer_url": row["offer_url"],
                "tutorial_text": row["tutorial_text"], "prices": json.loads(row["prices_json"]),
                "default_device_limit": row["default_device_limit"]}

    @app.put("/api/v1/bot-settings")
    def put_bot_settings(body: BotSettingsInput, _: str = Depends(require_admin)):
        keys = {f"{months}{suffix}" for months in (1, 3, 6, 12) for suffix in ("", "_unlimited")}
        if body.prices and (set(body.prices) != keys or any(not 1 <= value <= 1_000_000 for value in body.prices.values())):
            raise HTTPException(422, "Укажите восемь цен от 1 до 1 000 000 ₽")
        with connect() as db:
            old = dict(db.execute("SELECT * FROM bot_settings WHERE id=1").fetchone())
            prices = body.prices or json.loads(old["prices_json"])
            bot_token = body.bot_token.strip() if body.bot_token else old["bot_token"]
            merchant_id = body.merchant_id.strip() if body.merchant_id else old["merchant_id"]
            merchant_secret = body.merchant_secret.strip() if body.merchant_secret else old["merchant_secret"]
            if body.enabled and (not all((bot_token, merchant_id, merchant_secret, body.admin_telegram_id)) or set(prices) != keys):
                raise HTTPException(422, "Для включения нужны токен, данные Platega, Telegram ID и восемь цен")
            offer_url = valid_support_url(body.offer_url)
            db.execute("""UPDATE bot_settings SET enabled=?,bot_token=?,merchant_id=?,merchant_secret=?,
                          admin_telegram_id=?,offer_url=?,tutorial_text=?,prices_json=?,default_device_limit=? WHERE id=1""",
                       (int(body.enabled), bot_token, merchant_id, merchant_secret,
                        body.admin_telegram_id, offer_url, body.tutorial_text.strip(),
                        json.dumps(prices, sort_keys=True), body.default_device_limit))
        return get_bot_settings(_)

    @app.get("/api/v1/hosts")
    def list_hosts(_: str = Depends(require_admin)):
        with connect() as db:
            rows = db.execute("SELECT id,name,address,port,network,security,enabled,created_at FROM hosts ORDER BY id DESC").fetchall()
        return {"hosts": [dict(r) for r in rows]}

    @app.post("/api/v1/hosts/import", status_code=201)
    def import_hosts(body: ImportInput, _: str = Depends(require_admin)):
        text = body.text.strip()

        # Прямая ссылка на подписку — регистрируем её как источник и синхронизируем
        if text.startswith("http://") or text.startswith("https://"):
            with connect() as db:
                existing = db.execute("SELECT id FROM host_sources WHERE url=?", (text,)).fetchone()
                source_id = existing["id"] if existing else None

            if source_id is None:
                source_name = "Источник " + text.rsplit("/", 1)[-1][:20]
                with connect() as db:
                    cursor = db.execute(
                        "INSERT INTO host_sources(name, url, refresh_interval_minutes, enabled, created_at) VALUES (?,?,?,?,?)",
                        (source_name, text, 60, 1, datetime.now(timezone.utc).isoformat()),
                    )
                    source_id = cursor.lastrowid

            try:
                sync_host_source(db_path, source_id)
            except HTTPException:
                raise
            except Exception as exc:
                raise HTTPException(422, f"Ошибка загрузки подписки: {exc}")

            with connect() as db:
                rows = db.execute("SELECT id FROM hosts WHERE source_id=? ORDER BY id", (source_id,)).fetchall()
            return {"hosts": [get_host_public(get_host(r["id"])) for r in rows]}

        # Прямой текст: JSON-конфиг Xray, сырые VLESS-ссылки или Base64-подписка
        payload = text
        try:
            clean_text = "".join(text.split())
            missing_padding = len(clean_text) % 4
            if missing_padding:
                clean_text += "=" * (4 - missing_padding)
            decoded = base64.b64decode(clean_text, validate=True).decode("utf-8")
            if "vless://" in decoded or decoded.lstrip().startswith("{"):
                payload = decoded
        except Exception:
            pass

        if payload.lstrip().startswith("{"):
            profiles = parse_profiles(payload)
        else:
            from .profiles import parse_profiles_list
            profiles = parse_profiles_list(payload, kind="raw")

        links = [p.get("link") or vless_link(p) for p in profiles]
        now = datetime.now(timezone.utc).isoformat()
        ids = []
        with connect() as db:
            for profile, link in zip(profiles, links):
                exists = db.execute("SELECT 1 FROM hosts WHERE address=? AND port=?", (profile["address"], profile["port"])).fetchone()
                if exists:
                    continue
                cursor = db.execute("INSERT INTO hosts(name,address,port,network,security,link,source_json,created_at) VALUES (?,?,?,?,?,?,?,?)",
                                    (profile["name"], profile["address"], profile["port"], profile["network"], profile["security"], link,
                                     json.dumps(profile["source"], ensure_ascii=False), now))
                ids.append(cursor.lastrowid)
        return {"hosts": [get_host_public(get_host(host_id)) for host_id in ids]}

    @app.get("/api/v1/sources")
    def list_sources(_: str = Depends(require_admin)):
        with connect() as db:
            rows = db.execute("SELECT * FROM host_sources ORDER BY id DESC").fetchall()
        return {"sources": [dict(r) for r in rows]}

    @app.post("/api/v1/sources", status_code=201)
    def create_source(body: SourceCreateInput, _: str = Depends(require_admin)):
        with connect() as db:
            cursor = db.execute(
                "INSERT INTO host_sources(name, url, refresh_interval_minutes, enabled, created_at) VALUES (?,?,?,?,?)",
                (body.name, body.url, body.refresh_interval_minutes, 1, datetime.now(timezone.utc).isoformat()),
            )
            source_id = cursor.lastrowid
        try:
            sync_host_source(db_path, source_id)
        except Exception:
            pass
        with connect() as db:
            row = db.execute("SELECT * FROM host_sources WHERE id=?", (source_id,)).fetchone()
        return dict(row)

    @app.get("/api/v1/sources/{source_id}")
    def get_source(source_id: int, _: str = Depends(require_admin)):
        with connect() as db:
            row = db.execute("SELECT * FROM host_sources WHERE id=?", (source_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Источник не найден")
        return dict(row)

    @app.patch("/api/v1/sources/{source_id}")
    def update_source(source_id: int, body: SourceUpdateInput, _: str = Depends(require_admin)):
        with connect() as db:
            row = db.execute("SELECT * FROM host_sources WHERE id=?", (source_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Источник не найден")
            updates, params = [], []
            if body.name is not None:
                updates.append("name=?")
                params.append(body.name)
            if body.url is not None:
                updates.append("url=?")
                params.append(body.url)
            if body.refresh_interval_minutes is not None:
                updates.append("refresh_interval_minutes=?")
                params.append(body.refresh_interval_minutes)
            if body.enabled is not None:
                updates.append("enabled=?")
                params.append(1 if body.enabled else 0)
            if updates:
                params.append(source_id)
                db.execute(f"UPDATE host_sources SET {', '.join(updates)} WHERE id=?", params)
                new_row = db.execute("SELECT * FROM host_sources WHERE id=?", (source_id,)).fetchone()
        return dict(new_row)

    @app.delete("/api/v1/sources/{source_id}", status_code=204)
    def delete_source(source_id: int, _: str = Depends(require_admin)):
        with connect() as db:
            row = db.execute("SELECT id FROM host_sources WHERE id=?", (source_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Источник не найден")
            db.execute("DELETE FROM host_sources WHERE id=?", (source_id,))
            db.execute("DELETE FROM hosts WHERE source_id=?", (source_id,))

    @app.post("/api/v1/sources/{source_id}/refresh")
    def refresh_source(source_id: int, _: str = Depends(require_admin)):
        with connect() as db:
            row = db.execute("SELECT id FROM host_sources WHERE id=?", (source_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Источник не найден")
        result = sync_host_source(db_path, source_id)
        return result

    @app.delete("/api/v1/hosts", status_code=204)
    def delete_all_hosts(_: str = Depends(require_admin)):
        with connect() as db:
            db.execute("DELETE FROM hosts")

    @app.get("/api/v1/hosts/{host_id}")
    def show_host(host_id: int, _: str = Depends(require_admin)):
        return get_host_public(get_host(host_id))

    @app.get("/api/v1/hosts/{host_id}/source")
    def host_source(host_id: int, _: str = Depends(require_admin)):
        return JSONResponse(json.loads(get_host(host_id)["source_json"]))

    @app.patch("/api/v1/hosts/{host_id}")
    def update_host(host_id: int, body: HostPatch, _: str = Depends(require_admin)):
        host = get_host(host_id)
        name = body.name.strip() if body.name is not None else host["name"]
        if not name:
            raise HTTPException(422, "Имя не может быть пустым")
        enabled = int(body.enabled) if body.enabled is not None else host["enabled"]
        link = host["link"]
        if name != host["name"]:
            link = link.split("#", 1)[0] + "#" + quote(name, safe="")
        with connect() as db:
            db.execute("UPDATE hosts SET name=?, enabled=?, link=? WHERE id=?", (name, enabled, link, host_id))
        return get_host_public(get_host(host_id))

    @app.delete("/api/v1/hosts/{host_id}", status_code=204)
    def delete_host(host_id: int, _: str = Depends(require_admin)):
        get_host(host_id)
        with connect() as db:
            db.execute("DELETE FROM hosts WHERE id=?", (host_id,))

    @app.get("/api/v1/users")
    @app.get("/api/v1/subscribers")
    def list_subscribers(request: Request, _: str = Depends(require_subscriber_access)):
        with connect() as db:
            rows = db.execute("SELECT * FROM subscribers ORDER BY id DESC").fetchall()
            subscribers = [current_subscriber(db, row) for row in rows]
        return {"subscribers": [subscriber_response(subscriber, request) for subscriber in subscribers]}

    @app.post("/api/v1/users", status_code=201)
    @app.post("/api/v1/subscribers", status_code=201)
    def create_subscriber(body: SubscriberInput, request: Request, _: str = Depends(require_subscriber_access)):
        token = secrets.token_urlsafe(32)
        expiry = valid_expiry(body.expires_at)
        name = body.name.strip()
        title = (body.title or "RuGlobalNet 🇷🇺").strip()
        if not title:
            title = "RuGlobalNet 🇷🇺"
        if not name:
            raise HTTPException(422, "Имя покупателя не может быть пустым")
        now = datetime.now(timezone.utc).isoformat()
        with connect() as db:
            cursor = db.execute("INSERT INTO subscribers(name,title,token,expires_at,traffic_limit_gb,device_limit,created_at,usage_period_start) VALUES (?,?,?,?,?,?,?,?)",
                                (name, title, token, expiry, body.traffic_limit_gb, body.device_limit, now, now))
            subscriber_id = cursor.lastrowid
        return subscriber_response(get_subscriber(subscriber_id), request)

    @app.get("/api/v1/users/{subscriber_id}")
    @app.get("/api/v1/subscribers/{subscriber_id}")
    def show_subscriber(subscriber_id: int, request: Request, _: str = Depends(require_subscriber_access)):
        return subscriber_response(get_subscriber(subscriber_id), request)

    @app.patch("/api/v1/users/{subscriber_id}")
    @app.patch("/api/v1/subscribers/{subscriber_id}")
    def update_subscriber(subscriber_id: int, body: SubscriberPatch, request: Request, _: str = Depends(require_subscriber_access)):
        current = get_subscriber(subscriber_id)
        name = body.name.strip() if body.name is not None else current["name"]
        title = body.title.strip() if body.title is not None else current["title"]
        if not name:
            raise HTTPException(422, "Имя не может быть пустым")
        enabled = int(body.enabled) if body.enabled is not None else current["enabled"]
        expiry = valid_expiry(body.expires_at) if "expires_at" in body.model_fields_set else current["expires_at"]
        limit = body.traffic_limit_gb if "traffic_limit_gb" in body.model_fields_set else current["traffic_limit_gb"]
        device_limit = body.device_limit if "device_limit" in body.model_fields_set else current["device_limit"]
        with connect() as db:
            db.execute("UPDATE subscribers SET name=?, title=?, enabled=?, expires_at=?, traffic_limit_gb=?,device_limit=? WHERE id=?",
                       (name, title, enabled, expiry, limit, device_limit, subscriber_id))
        return subscriber_response(get_subscriber(subscriber_id), request)

    @app.post("/api/v1/users/{subscriber_id}/rotate")
    @app.post("/api/v1/subscribers/{subscriber_id}/rotate")
    def rotate_subscriber(subscriber_id: int, request: Request, _: str = Depends(require_subscriber_access)):
        get_subscriber(subscriber_id)
        token = secrets.token_urlsafe(32)
        with connect() as db:
            db.execute("UPDATE subscribers SET token=? WHERE id=?", (token, subscriber_id))
        return subscriber_response(get_subscriber(subscriber_id), request)

    @app.delete("/api/v1/users/{subscriber_id}", status_code=204)
    @app.delete("/api/v1/subscribers/{subscriber_id}", status_code=204)
    def delete_subscriber(subscriber_id: int, _: str = Depends(require_subscriber_access)):
        get_subscriber(subscriber_id)
        with connect() as db:
            db.execute("DELETE FROM subscriber_devices WHERE subscriber_id=?", (subscriber_id,))
            db.execute("UPDATE bot_users SET subscriber_id=NULL WHERE subscriber_id=?", (subscriber_id,))
            db.execute("DELETE FROM subscribers WHERE id=?", (subscriber_id,))

    def devices_for(db, subscriber_id: int):
        return [dict(row) for row in db.execute(
            "SELECT id,label,first_seen,last_seen FROM subscriber_devices WHERE subscriber_id=? ORDER BY last_seen DESC",
            (subscriber_id,))]

    @app.get("/api/v1/users/{subscriber_id}/devices")
    @app.get("/api/v1/subscribers/{subscriber_id}/devices")
    def list_devices(subscriber_id: int, _: str = Depends(require_subscriber_access)):
        get_subscriber(subscriber_id)
        with connect() as db:
            return {"devices": devices_for(db, subscriber_id)}

    @app.delete("/api/v1/users/{subscriber_id}/devices/{device_id}", status_code=204)
    @app.delete("/api/v1/subscribers/{subscriber_id}/devices/{device_id}", status_code=204)
    def delete_device(subscriber_id: int, device_id: int, _: str = Depends(require_subscriber_access)):
        get_subscriber(subscriber_id)
        with connect() as db:
            if not db.execute("DELETE FROM subscriber_devices WHERE subscriber_id=? AND id=?",
                              (subscriber_id, device_id)).rowcount:
                raise HTTPException(404, "Устройство не найдено")

    @app.get("/sub/{token}/devices")
    def subscriber_devices(token: str):
        with connect() as db:
            row = db.execute("SELECT id,device_limit FROM subscribers WHERE token=? AND enabled=1", (token,)).fetchone()
            if not row:
                raise HTTPException(404, "Подписка недоступна")
            return {"device_limit": row["device_limit"], "devices": devices_for(db, row["id"])}

    @app.delete("/sub/{token}/devices/{device_id}", status_code=204)
    def subscriber_delete_device(token: str, device_id: int):
        with connect() as db:
            row = db.execute("SELECT id FROM subscribers WHERE token=? AND enabled=1", (token,)).fetchone()
            if not row:
                raise HTTPException(404, "Подписка недоступна")
            if not db.execute("DELETE FROM subscriber_devices WHERE subscriber_id=? AND id=?", (row["id"], device_id)).rowcount:
                raise HTTPException(404, "Устройство не найдено")

    @app.put("/api/v1/users/{subscriber_id}/usage")
    @app.put("/api/v1/subscribers/{subscriber_id}/usage")
    def report_usage(subscriber_id: int, body: UsageInput, request: Request, _: str = Depends(require_subscriber_access)):
        with connect() as db:
            row = db.execute("SELECT * FROM subscribers WHERE id=?", (subscriber_id,)).fetchone()
            if not row:
                raise HTTPException(404, "Подписчик не найден")
            current = current_subscriber(db, row)
            if body.period_start != current["usage_period_start"]:
                raise HTTPException(409, "Период учёта изменился; получите актуальный usage_period_start")
            db.execute("UPDATE subscribers SET used_bytes=? WHERE id=?", (body.used_bytes, subscriber_id))
        return subscriber_response(get_subscriber(subscriber_id), request)

    def subscription_links(token: str):
        with connect() as db:
            subscriber = db.execute("SELECT * FROM subscribers WHERE token=?", (token,)).fetchone()
            if not subscriber or not subscriber["enabled"]:
                raise HTTPException(404, "Подписка недоступна")
            subscriber = current_subscriber(db, subscriber)
            subscriber.update(panel_settings())
            if subscriber["expires_at"] and datetime.fromisoformat(subscriber["expires_at"]) <= datetime.now(timezone.utc):
                return [RENEWAL_LINK], subscriber
            if subscriber["traffic_limit_gb"] and subscriber["used_bytes"] >= subscriber["traffic_limit_gb"] * 1024**3:
                return [RENEWAL_LINK], subscriber
            links = [r[0] for r in db.execute("SELECT link FROM hosts WHERE enabled=1 ORDER BY id")]
        return links, subscriber

    def subscription_raw_response(token: str, request: Request):
        links, subscriber = subscription_links(token)
        device_headers = {}
        if subscriber["device_limit"] and links != [RENEWAL_LINK]:
            hwid = request.headers.get("x-hwid", "")
            if not re.fullmatch(r"[A-Za-z0-9=-]{10,64}", hwid):
                return PlainTextResponse("Для этой подписки нужен клиент с X-HWID.", status_code=403,
                                         headers={"x-hwid-not-supported": "1", "x-hwid-limit": str(subscriber["device_limit"])})
            now = datetime.now(timezone.utc).isoformat()
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                found = db.execute("SELECT id FROM subscriber_devices WHERE subscriber_id=? AND hwid_hash=?",
                                   (subscriber["id"], hashlib.sha256(hwid.encode()).hexdigest())).fetchone()
                count = db.execute("SELECT COUNT(*) FROM subscriber_devices WHERE subscriber_id=?",
                                   (subscriber["id"],)).fetchone()[0]
                if not found and count >= subscriber["device_limit"]:
                    return PlainTextResponse("Лимит устройств достигнут. Удалите лишнее устройство на странице подписки.",
                                             status_code=403, headers={"x-hwid-max-devices-reached": "1",
                                                                       "x-hwid-active": str(count),
                                                                       "x-hwid-limit": str(subscriber["device_limit"])})
                if found:
                    db.execute("UPDATE subscriber_devices SET last_seen=? WHERE id=?", (now, found["id"]))
                else:
                    label = (request.headers.get("x-device-model") or request.headers.get("x-device-os") or "Устройство").strip()[:80]
                    db.execute("INSERT INTO subscriber_devices(subscriber_id,hwid_hash,label,first_seen,last_seen) VALUES (?,?,?,?,?)",
                               (subscriber["id"], hashlib.sha256(hwid.encode()).hexdigest(), label, now, now))
                    count += 1
            device_headers = {"x-hwid-active": str(count), "x-hwid-limit": str(subscriber["device_limit"])}
        payload = base64.b64encode(("\n".join(links) + ("\n" if links else "")).encode()).decode()
        expiry = int(datetime.fromisoformat(subscriber["expires_at"]).timestamp()) if subscriber["expires_at"] else 0
        total = (subscriber["traffic_limit_gb"] or 0) * 1024**3
        title_str = subscriber["title"] or "RuGlobalNet 🇷🇺"
        title_b64 = base64.b64encode(title_str.encode()).decode()
        title_quoted = quote(title_str)
        headers = {
            "Cache-Control": "no-store",
            "subscription-userinfo": f"upload=0; download={subscriber['used_bytes']}; total={total}; expire={expiry}",
            "profile-title": f"base64:{title_b64}",
            "profile-web-page-url": str(request.url_for("subscription", token=token)),
            "hide-settings": "1",
            "Content-Disposition": f'attachment; filename="{title_quoted}.txt"; filename*=UTF-8\'\'{title_quoted}.txt',
            **device_headers,
        }
        if subscriber["support_url"]:
            headers["support-url"] = subscriber["support_url"]
        if links == [RENEWAL_LINK]:
            headers["sub-expire"] = "1"
            if subscriber["support_url"]:
                headers["sub-expire-button-link"] = subscriber["support_url"]
        return PlainTextResponse(payload, headers=headers)

    @app.get("/sub/{token}")
    def subscription(token: str, request: Request):
        links, subscriber = subscription_links(token)
        if "text/html" not in request.headers.get("accept", "") or "happ" in request.headers.get("user-agent", "").lower():
            return subscription_raw_response(token, request)
        raw_url = str(request.url_for("subscription_raw", token=token))
        raw_url_esc = html.escape(raw_url, quote=True)
        title = html.escape(subscriber["title"])
        support_link = (f'<a class="support" href="{html.escape(subscriber["support_url"], quote=True)}" rel="noopener">Поддержка</a>'
                        if subscriber["support_url"] else "")
        if subscriber["expires_at"] and datetime.fromisoformat(subscriber["expires_at"]) <= datetime.now(timezone.utc):
            status = "Срок подписки истёк"
        elif links == [RENEWAL_LINK]:
            status = "Лимит трафика исчерпан"
        else:
            status = "Подписка готова к добавлению"
        device_html = ""
        device_js = ""
        if subscriber["device_limit"]:
            device_html = f'''<section class="card device-card">
                <h2 style="margin:0 0 10px;font-size:1.1rem;font-weight:700;color:var(--text-main)">Устройства</h2>
                <p style="color:var(--text-muted);font-size:0.9rem;margin-bottom:14px">Лимит: {subscriber["device_limit"]}. Если устройство больше не используется, удалите его здесь. Доступ для нового устройства восстановится при следующем обновлении подписки.</p>
                <div id="devices" style="display:flex;flex-direction:column;gap:8px"></div>
            </section>'''
            device_js = f'''<script>
(function(){{
    var box = document.getElementById('devices');
    if (!box) return;
    function load() {{
        fetch('/sub/{token}/devices').then(function(r){{return r.json();}}).then(function(data){{
            box.innerHTML = '';
            for (var i = 0; i < data.devices.length; i++) {{
                var d = data.devices[i];
                var row = document.createElement('div');
                row.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:10px;background:rgba(255,255,255,0.04);border:1px solid var(--border);border-radius:12px;padding:10px 14px;margin-bottom:8px';
                var name = document.createElement('span');
                name.style.cssText = 'color:var(--text-main);font-size:0.92rem;font-weight:600';
                name.textContent = d.label;
                var b = document.createElement('button');
                b.style.cssText = 'border:0;background:transparent;color:var(--danger);font-weight:600;font-size:0.85rem;cursor:pointer;padding:4px 8px';
                b.textContent = 'Удалить';
                (function(id){{
                    b.onclick = function(){{
                        if(!confirm('Удалить устройство?'))return;
                        fetch('/sub/{token}/devices/'+id,{{method:'DELETE'}}).then(function(r){{if(r.ok)load();}});
                    }};
                }})(d.id);
                row.append(name, b);
                box.append(row);
            }}
        }});
    }}
    load();
}})();
</script>'''
        page = f'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"><meta name="theme-color" content="#0b090f"><title>{title} — HAPP & INCY</title>
<style>
:root{{--bg:#0b090f;--card:#14101c;--card-sub:#1c1626;--primary:#8b5cf6;--primary-h:#a78bfa;--primary-g:rgba(139,92,246,0.4);--incy:#06b6d4;--incy-g:rgba(6,182,212,0.4);--text:#f8fafc;--muted:#94a3b8;--border:#2e224d;--green:#10b981;--danger:#e5a6a0}}
*{{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-tap-highlight-color:transparent}}
body{{background:var(--bg);color:var(--text);line-height:1.5;min-height:100vh;padding:2.5rem 1rem 3rem;background-image:radial-gradient(circle at 50% 0%,rgba(139,92,246,0.22) 0%,transparent 60%),radial-gradient(circle at 80% 50%,rgba(6,182,212,0.08) 0%,transparent 40%)}}
.container{{max-width:640px;margin:0 auto}}
.header{{text-align:center;margin-bottom:1.75rem}}
.title{{font-size:2.2rem;font-weight:800;letter-spacing:-.03em;background:linear-gradient(135deg,#fff 30%,#c4b5fd 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:6px}}
.status{{color:var(--muted);font-size:.9rem}}
.status.ok{{color:var(--green);font-weight:600}}
.status.warn{{color:var(--danger);font-weight:600}}
.tabs-nav{{display:grid;grid-template-columns:1fr 1fr;background:var(--card-sub);padding:4px;border-radius:16px;border:1px solid var(--border);margin-bottom:1.5rem;gap:4px}}
.tab-btn{{background:transparent;border:0;color:var(--muted);padding:.85rem 1rem;font-size:1.02rem;font-weight:700;border-radius:12px;cursor:pointer;transition:all .25s;display:flex;align-items:center;justify-content:center;gap:8px}}
.tab-btn.active.happ-tab{{background:var(--primary);color:#fff;box-shadow:0 4px 20px var(--primary-g)}}
.tab-btn.active.incy-tab{{background:var(--incy);color:#082f49;box-shadow:0 4px 20px var(--incy-g)}}
.tab-btn:hover:not(.active){{color:var(--text);background:rgba(255,255,255,0.04)}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:1.5rem;padding:1.75rem;margin-bottom:1.25rem;box-shadow:0 20px 40px -10px rgba(0,0,0,.7),inset 0 1px 0 rgba(255,255,255,.05)}}
.app-hero{{display:flex;align-items:center;gap:12px;margin-bottom:1.4rem;padding-bottom:1rem;border-bottom:1px solid rgba(255,255,255,0.06)}}
.app-icon{{width:48px;height:48px;border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:1.4rem;flex-shrink:0}}
.icon-happ{{background:linear-gradient(135deg,#8b5cf6,#6366f1);color:#fff}}
.icon-incy{{background:linear-gradient(135deg,#06b6d4,#0284c7);color:#082f49}}
.app-title{{font-size:1.15rem;font-weight:700}}
.app-tag{{font-size:.8rem;color:var(--muted);margin-top:2px}}
.step{{margin-bottom:1.5rem;position:relative}}
.step:last-child{{margin-bottom:0}}
.step-header{{display:flex;align-items:center;margin-bottom:.5rem;gap:10px}}
.step-number{{background:rgba(255,255,255,0.08);color:#c4b5fd;width:28px;height:28px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:.85rem;flex-shrink:0}}
.step-title{{font-size:1rem;font-weight:700;color:var(--text)}}
.step-content p{{font-size:.9rem;color:var(--muted);margin-bottom:.75rem;line-height:1.5}}
.os-group{{display:flex;gap:8px;margin-top:.75rem;flex-wrap:wrap}}
.os-btn{{flex:1;min-width:0;display:flex;align-items:center;justify-content:center;gap:6px;padding:.65rem .55rem;border-radius:12px;font-size:.88rem;font-weight:600;text-decoration:none;color:var(--text);background:rgba(255,255,255,0.04);border:1px solid var(--border);transition:all .2s;white-space:nowrap}}
.os-btn:hover{{background:rgba(255,255,255,0.09);border-color:rgba(255,255,255,0.2);transform:translateY(-1px)}}
.os-btn .os-icon{{font-size:1.05rem}}
.btn{{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:.9rem 1.2rem;border-radius:14px;font-size:1rem;font-weight:700;text-decoration:none;transition:all .25s;cursor:pointer;border:0}}
.btn-happ{{background:var(--primary);color:#fff;box-shadow:0 6px 24px var(--primary-g)}}
.btn-happ:hover{{background:var(--primary-h);transform:translateY(-1px)}}
.btn-incy{{background:var(--incy);color:#082f49;box-shadow:0 6px 24px var(--incy-g)}}
.btn-incy:hover{{filter:brightness(1.1);transform:translateY(-1px)}}
.sub-link-row{{display:flex;align-items:center;gap:10px;margin-top:.85rem}}
.sub-link-label{{font-size:.82rem;color:var(--muted);font-weight:600;flex-shrink:0}}
.sub-link-input{{flex:1;min-width:0;background:rgba(255,255,255,0.04);border:1px solid var(--border);border-radius:10px;padding:.55rem .75rem;font-size:.8rem;color:var(--text);font-family:monospace;outline:none}}
.sub-link-input:focus{{border-color:var(--primary)}}
.btn-copy{{background:var(--card-sub);border:1px solid var(--border);color:var(--text);padding:6px 12px;border-radius:8px;font-size:.8rem;font-weight:600;cursor:pointer;white-space:nowrap;transition:all .2s;flex-shrink:0}}
.btn-copy:hover{{background:var(--primary);color:#fff;border-color:var(--primary)}}
.footer{{text-align:center;color:var(--muted);font-size:.85rem;margin-top:1.25rem}}
.footer a{{color:var(--primary-h);text-decoration:none;font-weight:600}}
@media(max-width:640px){{body{{padding:1.5rem .85rem 2.5rem}}.card{{padding:1.25rem}}.title{{font-size:1.8rem}}.os-btn{{min-width:80px;padding:.55rem .4rem;font-size:.82rem}}}}
</style></head><body>
<div class="container">
    <div class="header">
        <h1 class="title">{title}</h1>
        <div class="status {'ok' if status == 'Подписка готова к добавлению' else 'warn'}">{status}</div>
    </div>

    <div class="tabs-nav">
        <button class="tab-btn active happ-tab" id="btnTabHapp" onclick="switchTab('happ')"><span>📱</span> HAPP</button>
        <button class="tab-btn incy-tab" id="btnTabIncy" onclick="switchTab('incy')"><span>⚡</span> INCY</button>
    </div>

    <div class="card" id="sectionHapp">
        <div class="app-hero">
            <div class="app-icon icon-happ">📱</div>
            <div><div class="app-title">Подключение через Happ</div><div class="app-tag">Android · iPhone/iPad · Windows · macOS</div></div>
        </div>
        <div class="step">
            <div class="step-header"><div class="step-number">1</div><div class="step-title">Установить Happ</div></div>
            <div class="step-content">
                <p>Скачайте официальный клиент Happ для вашего устройства:</p>
                <div class="os-group">
                    <a href="https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🤖</span> Android</a>
                    <a href="https://apps.apple.com/us/app/happ-proxy-utility/id6504287215" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🍎</span> iOS</a>
                    <a href="https://github.com/Happ-proxy/happ-desktop/releases/latest/download/setup-Happ.x64.exe" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🪟</span> Windows</a>
                    <a href="https://github.com/Happ-proxy/happ-desktop/releases/latest/download/Happ-macOS-x64.zip" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🧭</span> macOS</a>
                </div>
            </div>
        </div>
        <div class="step">
            <div class="step-header"><div class="step-number">2</div><div class="step-title">Добавить подписку в один клик</div></div>
            <div class="step-content">
                <p>Нажмите кнопку — Happ откроется и автоматически импортирует сервера.</p>
                <a href="happ://add/{raw_url_esc}" class="btn btn-happ">🚀 Добавить в Happ</a>
                <div class="sub-link-row">
                    <span class="sub-link-label">Ссылка подписки</span>
                    <input class="sub-link-input" readonly onclick="this.select()" value="{raw_url_esc}" id="happLink">
                    <button class="btn-copy" onclick="document.getElementById('happLink').select();document.execCommand('copy')">Копировать</button>
                </div>
            </div>
        </div>
        <div class="step">
            <div class="step-header"><div class="step-number">3</div><div class="step-title">Включить VPN</div></div>
            <div class="step-content"><p>В главном окне Happ выберите любой сервер и нажмите кнопку подключения.</p></div>
        </div>
    </div>

    <div class="card" id="sectionIncy" style="display:none">
        <div class="app-hero">
            <div class="app-icon icon-incy">⚡</div>
            <div><div class="app-title">Подключение через Incy</div><div class="app-tag">Сверхбыстрый клиент VLESS</div></div>
        </div>
        <div class="step">
            <div class="step-header"><div class="step-number">1</div><div class="step-title">Установить Incy</div></div>
            <div class="step-content">
                <p>Установите приложение Incy для вашего устройства:</p>
                <div class="os-group">
                    <a href="https://play.google.com/store/apps/details?id=llc.itdev.incy" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🤖</span> Android</a>
                    <a href="https://github.com/INCY-DEV/incy-platforms/releases/latest" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🪟</span> Windows</a>
                    <a href="https://apps.apple.com/us/app/incy/id6756943388" target="_blank" rel="noopener" class="os-btn"><span class="os-icon">🧭</span> macOS</a>
                </div>
            </div>
        </div>
        <div class="step">
            <div class="step-header"><div class="step-number">2</div><div class="step-title">Добавить подписку в один клик</div></div>
            <div class="step-content">
                <p>Нажмите кнопку — Incy запустится и загрузит подписку.</p>
                <a href="incy://add/{raw_url_esc}" class="btn btn-incy">⚡ Добавить в Incy</a>
                <div class="sub-link-row">
                    <span class="sub-link-label">Ссылка подписки</span>
                    <input class="sub-link-input" readonly onclick="this.select()" value="{raw_url_esc}" id="incyLink">
                    <button class="btn-copy" onclick="document.getElementById('incyLink').select();document.execCommand('copy')">Копировать</button>
                </div>
            </div>
        </div>
        <div class="step">
            <div class="step-header"><div class="step-number">3</div><div class="step-title">Выбрать сервер и старт</div></div>
            <div class="step-content"><p>Выберите подходящий сервер и активируйте защиту.</p></div>
        </div>
    </div>

    {device_html}

    <div class="footer">{support_link}</div>
</div>

<script>
function switchTab(app) {{
    var bh = document.getElementById('btnTabHapp');
    var bi = document.getElementById('btnTabIncy');
    var sh = document.getElementById('sectionHapp');
    var si = document.getElementById('sectionIncy');
    if (app === 'happ') {{
        bh.classList.add('active'); bi.classList.remove('active');
        sh.style.display = 'block'; si.style.display = 'none';
    }} else {{
        bi.classList.add('active'); bh.classList.remove('active');
        si.style.display = 'block'; sh.style.display = 'none';
    }}
}}
</script>
{device_js}
</body></html>'''
        return HTMLResponse(page, headers={"Cache-Control": "no-store"})

    @app.get("/sub/{token}/raw")
    def subscription_raw(token: str, request: Request):
        return subscription_raw_response(token, request)

    @app.get("/sub/{token}/links")
    def subscription_plain_links(token: str, request: Request):
        result = subscription_raw_response(token, request)
        if result.status_code != 200:
            return result
        links, _ = subscription_links(token)
        return PlainTextResponse("\n".join(links) + ("\n" if links else ""),
                                 headers={"Cache-Control": "no-store", "hide-settings": "1"})

    # Harvester Global State
    harvester_state = {
        "is_running": False,
        "logs": [],
        "last_run": None,
    }

    def append_harvester_log(msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        harvester_state["logs"].append(f"[{ts}] {msg}")
        if len(harvester_state["logs"]) > 200:
            harvester_state["logs"].pop(0)

    def _run_harvester_task():
        if harvester_state["is_running"]:
            return
        harvester_state["is_running"] = True
        append_harvester_log("=== Запуск сбора и тестирования Harvester ===")
        try:
            # Run harvester in a separate thread to avoid blocking
            asyncio.run(harvester_module.main())
            append_harvester_log("=== Работа парсера успешно завершена ===")
            now_iso = datetime.now(timezone.utc).isoformat()
            harvester_state["last_run"] = now_iso
            with connect() as db:
                db.execute("UPDATE harvester_settings SET last_run=? WHERE id=1", (now_iso,))
        except Exception as e:
            append_harvester_log(f"ОШИБКА: {str(e)}")
        finally:
            harvester_state["is_running"] = False


    @app.post("/api/v1/harvester/run")
    def run_harvester(background_tasks: BackgroundTasks, _: str = Depends(require_admin)):
        if harvester_state["is_running"]:
            raise HTTPException(400, "Парсер уже выполняется")
        background_tasks.add_task(_run_harvester_task)
        return {"status": "started"}

    @app.get("/api/v1/harvester/status")
    def get_harvester_status(_: str = Depends(require_admin)):
        with connect() as db:
            row = dict(db.execute("SELECT * FROM harvester_settings WHERE id=1").fetchone())
        
        last_run = harvester_state["last_run"] or row.get("last_run")
        if not last_run and harvester_module.CAMOUFLAGE_DIR.exists():
            files = sorted(harvester_module.CAMOUFLAGE_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
            if files:
                last_run = datetime.fromtimestamp(files[0].stat().st_mtime, timezone.utc).isoformat()

        status = "running" if harvester_state["is_running"] else "idle"
        return {
            "status": status,
            "last_run": last_run,
            "enabled": bool(row["enabled"]),
            "interval_minutes": row["interval_minutes"],
            "logs": "\n".join(harvester_state["logs"]) if harvester_state["logs"] else "Логи пока пусты..."
        }

    @app.put("/api/v1/harvester/settings")
    def put_harvester_settings(body: HarvesterSettingsInput, _: str = Depends(require_admin)):
        with connect() as db:
            db.execute("UPDATE harvester_settings SET enabled=?, interval_minutes=? WHERE id=1",
                       (int(body.enabled), body.interval_minutes))
        return get_harvester_status(_)

    # Mount camouflage files in root at the very end so it doesn't intercept API routes
    app.mount("/", StaticFiles(directory=str(harvester_module.CAMOUFLAGE_DIR)), name="camouflage")

    return app


def get_host_public(host: dict) -> dict:
    return {key: host[key] for key in ("id", "name", "address", "port", "network", "security", "enabled", "created_at")}
