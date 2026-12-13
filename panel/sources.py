import asyncio
import base64
import json
import logging
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException
from .profiles import download_subscription_url, parse_profiles_list, vless_link

logger = logging.getLogger(__name__)


def sync_host_source(db_path: Path, source_id: int) -> dict:
    with closing(sqlite3.connect(db_path)) as db:
        db.row_factory = sqlite3.Row
        source = db.execute("SELECT * FROM host_sources WHERE id=?", (source_id,)).fetchone()
        if not source:
            raise HTTPException(404, "Источник не найден")
        source_dict = dict(source)

    url = source_dict["url"]
    try:
        fetched_text = download_subscription_url(url)
        clean_text = "".join(fetched_text.split())
        missing_padding = len(clean_text) % 4
        if missing_padding:
            clean_text += '=' * (4 - missing_padding)
        try:
            decoded = base64.b64decode(clean_text, validate=True).decode("utf-8", errors="replace")
            if "vless://" in decoded or decoded.strip().startswith("{"):
                fetched_text = decoded
        except Exception:
            pass

        if fetched_text.strip().startswith("{"):
            profiles = parse_profiles_list(fetched_text, kind="json")
        else:
            profiles = parse_profiles_list(fetched_text, kind="raw")

        links = [p.get("link") or vless_link(p) for p in profiles]
        now_iso = datetime.now(timezone.utc).isoformat()

        with closing(sqlite3.connect(db_path)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM hosts WHERE source_id=?", (source_id,))
            count = 0
            for profile, link in zip(profiles, links):
                source_json = json.dumps(profile.get("outbound", profile.get("source", {})), ensure_ascii=False)
                db.execute(
                    "INSERT INTO hosts(name,address,port,network,security,link,source_json,enabled,created_at,source_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (profile["name"], profile["address"], profile["port"], profile["network"], profile["security"], link, source_json, 1, now_iso, source_id)
                )
                count += 1
            db.execute(
                "UPDATE host_sources SET last_refreshed_at=?, last_status='OK', hosts_count=? WHERE id=?",
                (now_iso, count, source_id)
            )
            db.commit()
            return {"status": "OK", "hosts_count": count, "last_refreshed_at": now_iso}
    except Exception as exc:
        err_msg = str(exc)[:200]
        now_iso = datetime.now(timezone.utc).isoformat()
        with closing(sqlite3.connect(db_path)) as db:
            db.execute(
                "UPDATE host_sources SET last_status=? WHERE id=?",
                (f"Ошибка: {err_msg}", source_id)
            )
            db.commit()
        raise HTTPException(400, f"Ошибка обновления источника: {err_msg}")


async def background_source_refresher(db_path: Path, stop_event: asyncio.Event):
    while not stop_event.is_set():
        try:
            now = datetime.now(timezone.utc)
            with closing(sqlite3.connect(db_path)) as db:
                db.row_factory = sqlite3.Row
                sources = db.execute("SELECT * FROM host_sources WHERE enabled=1").fetchall()

            for source in sources:
                if stop_event.is_set():
                    break
                s = dict(source)
                last_ref = s["last_refreshed_at"]
                interval = s["refresh_interval_minutes"]
                should_refresh = False
                if not last_ref:
                    should_refresh = True
                else:
                    try:
                        last_time = datetime.fromisoformat(last_ref)
                        if (now - last_time).total_seconds() >= interval * 60:
                            should_refresh = True
                    except Exception:
                        should_refresh = True

                if should_refresh:
                    try:
                        await asyncio.to_thread(sync_host_source, db_path, s["id"])
                    except Exception as exc:
                        logger.error("Auto refresh failed for source %s: %s", s["id"], exc)
        except Exception as exc:
            logger.error("Error in background refresher loop: %s", exc)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=30.0)
        except asyncio.TimeoutError:
            pass
