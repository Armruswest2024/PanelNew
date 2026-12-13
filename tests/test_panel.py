import base64
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from fastapi.testclient import TestClient

from panel import app as panel_app
from panel.app import create_app
from panel.profiles import parse_profiles, parse_profiles_list, vless_link
from panel.security import hash_password


SAMPLE = {
    "dns": {"servers": ["1.1.1.1"]},
    "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
    "outbounds": [
        {
            "tag": "pl",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "example.org", "port": 443, "users": [{"id": "11111111-2222-4333-8444-555555555555", "encryption": "none"}]}]},
            "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": {"serverName": "example.org", "publicKey": "test_public_key", "fingerprint": "firefox"}, "xhttpSettings": {"path": "/xhttp", "mode": "auto"}},
        },
        {
            "tag": "nl",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "example.net", "port": 2149, "users": [{"id": "11111111-2222-4333-8444-555555555555", "encryption": "none"}]}]},
            "streamSettings": {"network": "grpc", "security": "reality", "realitySettings": {"serverName": "github.io", "publicKey": "another_public_key", "fingerprint": "chrome"}, "grpcSettings": {"serviceName": "service-01"}},
        },
        {"tag": "direct", "protocol": "freedom"},
    ],
}


class ProfileTests(unittest.TestCase):
    def test_import_extracts_all_proxy_outbounds_and_preserves_source(self):
        profiles = parse_profiles(json.dumps(SAMPLE))
        self.assertEqual([p["name"] for p in profiles], ["pl", "nl"])
        self.assertEqual(profiles[0]["source"], SAMPLE)

    def test_vless_link_has_xhttp_reality_fields(self):
        link = vless_link(parse_profiles(json.dumps(SAMPLE))[0])
        self.assertIn("vless://11111111-2222-4333-8444-555555555555@example.org:443?", link)
        self.assertIn("type=xhttp", link)
        self.assertIn("security=reality", link)
        self.assertIn("pbk=test_public_key", link)
        self.assertIn("path=%2Fxhttp", link)

    def test_vless_link_has_grpc_service_name(self):
        link = vless_link(parse_profiles(json.dumps(SAMPLE))[1])
        self.assertIn("type=grpc", link)
        self.assertIn("serviceName=service-01", link)

    def test_raw_vless_reality_link_keeps_all_reality_fields(self):
        raw = ("vless://b8313e97-1111-2222-3333-444455556666@1.2.3.4:443"
               "?security=reality&type=tcp&pbk=AbCdEf12&fp=chrome&sni=yahoo.com"
               "&sid=abcdef12&spx=%2F&flow=xtls-rprx-vision#Estonia")
        profiles = parse_profiles_list(raw, kind="raw")
        self.assertEqual(len(profiles), 1)
        p = profiles[0]
        self.assertEqual(p["name"], "Estonia")
        self.assertEqual(p["address"], "1.2.3.4")
        self.assertEqual(p["network"], "tcp")
        self.assertEqual(p["security"], "reality")
        self.assertEqual(p["outbound"]["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision")
        reality = p["outbound"]["streamSettings"]["realitySettings"]
        self.assertEqual(reality["publicKey"], "AbCdEf12")
        self.assertEqual(reality["shortId"], "abcdef12")
        self.assertEqual(reality["serverName"], "yahoo.com")
        self.assertEqual(reality["spiderX"], "/")
        self.assertEqual(reality["fingerprint"], "chrome")
        # Оригинальная ссылка сохраняется без потерь
        self.assertEqual(p.get("link"), raw)
        # Регенерация через vless_link тоже не теряет поля
        link = vless_link(p)
        for fragment in ("pbk=AbCdEf12", "sid=abcdef12", "sni=yahoo.com", "spx=%2F",
                         "flow=xtls-rprx-vision", "fp=chrome"):
            self.assertIn(fragment, link)

    def test_raw_vless_tls_ws_link_keeps_transport_fields(self):
        raw = ("vless://aaaa-bbbb@5.6.7.8:443"
               "?encryption=none&security=tls&type=ws&host=domain.com&path=%2Fws"
               "&alpn=h2,http%2F1.1&fingerprint=chrome#Germany")
        p = parse_profiles_list(raw, kind="raw")[0]
        self.assertEqual(p["name"], "Germany")
        ws = p["outbound"]["streamSettings"]["wsSettings"]
        self.assertEqual(ws["host"], "domain.com")
        self.assertEqual(ws["path"], "/ws")
        tls = p["outbound"]["streamSettings"]["tlsSettings"]
        self.assertEqual(tls["alpn"], ["h2", "http/1.1"])
        self.assertEqual(tls["fingerprint"], "chrome")
        link = vless_link(p)
        self.assertIn("host=domain.com", link)
        self.assertIn("path=%2Fws", link)

    def test_raw_vless_grpc_link_keeps_service_name(self):
        raw = ("vless://eeee-ffff@9.9.9.9:20002"
               "?security=reality&type=grpc&serviceName=svc1&authority=domain.com"
               "&pbk=SomeKey&sni=domain.com#Grpc")
        p = parse_profiles_list(raw, kind="raw")[0]
        grpc = p["outbound"]["streamSettings"]["grpcSettings"]
        self.assertEqual(grpc["serviceName"], "svc1")
        self.assertEqual(grpc["authority"], "domain.com")
        link = vless_link(p)
        self.assertIn("serviceName=svc1", link)
        self.assertIn("authority=domain.com", link)

    def test_raw_vless_ipv6_address_keeps_brackets(self):
        raw = ("vless://cccc-dddd@[2001:db8::1]:443"
               "?security=reality&type=xhttp&mode=auto&path=%2Fx#IPv6")
        p = parse_profiles_list(raw, kind="raw")[0]
        self.assertEqual(p["address"], "2001:db8::1")
        link = vless_link(p)
        self.assertIn("@[2001:db8::1]:443", link)
        self.assertIn("mode=auto", link)

    def test_raw_vless_base64_subscription_decodes(self):
        raw = "vless://aaaa-bbbb@5.6.7.8:443?encryption=none&security=tls&type=ws&path=%2Fws#Name"
        encoded = base64.b64encode(raw.encode()).decode()
        p = parse_profiles_list(encoded, kind="raw")[0]
        self.assertEqual(p["name"], "Name")
        self.assertEqual(p["address"], "5.6.7.8")

    def test_rejects_non_proxy_config(self):
        with self.assertRaises(ValueError):
            parse_profiles('{"outbounds":[{"protocol":"freedom"}]}')

    def test_monthly_usage_period_keeps_creation_day_when_possible(self):
        created = datetime(2026, 1, 31, 10, tzinfo=timezone.utc)
        self.assertEqual(panel_app.monthly_period_start(created, datetime(2026, 2, 27, tzinfo=timezone.utc)), created)
        self.assertEqual(panel_app.monthly_period_start(created, datetime(2026, 2, 28, 10, tzinfo=timezone.utc)),
                         datetime(2026, 2, 28, 10, tzinfo=timezone.utc))
        self.assertEqual(panel_app.monthly_period_start(created, datetime(2026, 3, 30, tzinfo=timezone.utc)),
                         datetime(2026, 2, 28, 10, tzinfo=timezone.utc))
        self.assertEqual(panel_app.monthly_period_start(created, datetime(2026, 3, 31, 10, tzinfo=timezone.utc)),
                         datetime(2026, 3, 31, 10, tzinfo=timezone.utc))


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        app = create_app(Path(self.tmp.name) / "panel.db", "admin", hash_password("correct horse battery staple"))
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()

    def login(self):
        r = self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "correct horse battery staple"})
        self.assertEqual(r.status_code, 200)
        return {"Authorization": "Bearer " + r.json()["token"]}

    def test_admin_auth_and_subscription_lifecycle(self):
        self.assertEqual(self.client.get("/api/v1/hosts").status_code, 401)
        self.assertEqual(self.client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"}).status_code, 401)
        headers = self.login()
        imported = self.client.post("/api/v1/hosts/import", json={"text": json.dumps(SAMPLE)}, headers=headers)
        self.assertEqual(imported.status_code, 201)
        self.assertEqual(len(imported.json()["hosts"]), 2)
        created = self.client.post("/api/v1/subscribers", json={"name": "Alice"}, headers=headers)
        self.assertEqual(created.status_code, 201)
        subscriber = created.json()
        token = subscriber["token"]
        response = self.client.get("/sub/" + token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        links = base64.b64decode(response.text).decode().splitlines()
        self.assertEqual(len(links), 2)
        self.assertIn("example.org", links[0])
        host_id = imported.json()["hosts"][0]["id"]
        self.assertEqual(self.client.patch(f"/api/v1/hosts/{host_id}", json={"enabled": False}, headers=headers).status_code, 200)
        self.assertEqual(len(base64.b64decode(self.client.get("/sub/" + token).text).decode().splitlines()), 1)
        self.assertEqual(self.client.patch(f"/api/v1/subscribers/{subscriber['id']}", json={"enabled": False}, headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/sub/" + token).status_code, 404)

    def test_expired_subscriber_receives_only_renewal_host(self):
        headers = self.login()
        created = self.client.post("/api/v1/subscribers", json={"name": "Expired", "expires_at": "2000-01-01T00:00:00Z"}, headers=headers)
        self.assertEqual(created.status_code, 201)
        token = created.json()["token"]
        response = self.client.get("/sub/" + token)
        self.assertEqual(response.status_code, 200)
        links = base64.b64decode(response.text).decode().splitlines()
        self.assertEqual(len(links), 1)
        self.assertTrue(links[0].startswith("ss://"))
        self.assertEqual(unquote(links[0].split("#", 1)[1]), "продлите подписку")
        self.assertNotIn("example.org", links[0])

    def test_subscription_title_support_and_happ_page(self):
        headers = self.login()
        configured = self.client.put("/api/v1/appearance", json={
            "title": "Общак Плюс", "support_url": "https://t.me/support_example"}, headers=headers)
        self.assertEqual(configured.status_code, 200)
        created = self.client.post("/api/v1/subscribers", json={
            "name": "Buyer 1",
            "expires_at": "2030-01-01T00:00:00Z",
        }, headers=headers)
        self.assertEqual(created.status_code, 201)
        subscriber = created.json()
        self.assertEqual(subscriber["subscription_url"], f"http://testserver/sub/{subscriber['token']}")
        raw = self.client.get("/sub/" + subscriber["token"])
        self.assertEqual(base64.b64decode(raw.headers["profile-title"]).decode(), "Общак Плюс")
        self.assertEqual(raw.headers["support-url"], "https://t.me/support_example")
        self.assertEqual(raw.headers["hide-settings"], "1")
        page = self.client.get("/sub/" + subscriber["token"], headers={"Accept": "text/html"})
        self.assertEqual(page.status_code, 200)
        self.assertIn("Добавить в Happ", page.text)
        self.assertIn(f"happ://add/http://testserver/sub/{subscriber['token']}/raw", page.text)
        self.assertIn("https://t.me/support_example", page.text)
        explicit_raw = self.client.get(f"/sub/{subscriber['token']}/raw")
        self.assertEqual(explicit_raw.status_code, 200)
        self.assertEqual(explicit_raw.headers["hide-settings"], "1")
        self.assertEqual(self.client.get(f"/sub/{subscriber['token']}/links").headers["hide-settings"], "1")

    def test_api_key_creates_subscriber_but_cannot_manage_hosts(self):
        admin = self.login()
        response = self.client.post("/api/v1/api-keys", json={"name": "Telegram bot"}, headers=admin)
        self.assertEqual(response.status_code, 201)
        key = response.json()["key"]
        bot = {"Authorization": "Bearer " + key}
        created = self.client.post("/api/v1/users", json={
            "name": "buyer-42", "expires_at": "2030-02-01T00:00:00Z",
            "traffic_limit_gb": 30, "device_limit": 2,
        }, headers=bot)
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json()["traffic_limit_gb"], 30)
        self.assertTrue(created.json()["subscription_url"].endswith("/sub/" + created.json()["token"]))
        self.assertEqual(self.client.get(f"/api/v1/users/{created.json()['id']}", headers=bot).json()["device_limit"], 2)
        self.assertEqual(self.client.get("/api/v1/hosts", headers=bot).status_code, 401)
        self.assertEqual(self.client.get("/api/v1/api-keys", headers=bot).status_code, 401)
        self.assertNotIn("key", self.client.get("/api/v1/api-keys", headers=admin).json()["api_keys"][0])
        self.assertEqual(self.client.delete(f"/api/v1/api-keys/{response.json()['id']}", headers=admin).status_code, 204)
        self.assertEqual(self.client.get("/api/v1/subscribers", headers=bot).status_code, 401)

    def test_existing_database_is_migrated_without_losing_subscribers(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "old.db"
            with closing(sqlite3.connect(db_path)) as db:
                db.execute("""CREATE TABLE subscribers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                    token TEXT NOT NULL UNIQUE, expires_at TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)""")
                db.execute("INSERT INTO subscribers(name,token,created_at) VALUES (?,?,?)",
                           ("Old", "old-token", "2026-01-01T00:00:00+00:00"))
                db.commit()
            app = create_app(db_path, "admin", hash_password("correct horse battery staple"))
            with TestClient(app) as client:
                response = client.get("/sub/old-token")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(base64.b64decode(response.headers["profile-title"]).decode(), "RuGlobalNet")

    def test_reported_usage_blocks_refresh_and_resets_each_month(self):
        headers = self.login()
        created = self.client.post("/api/v1/subscribers", json={"name": "Metered", "traffic_limit_gb": 1}, headers=headers).json()
        subscriber_id = created["id"]
        token = created["token"]
        limit = 1024**3
        reported = self.client.put(f"/api/v1/subscribers/{subscriber_id}/usage", json={
            "used_bytes": limit, "period_start": created["usage_period_start"]}, headers=headers)
        self.assertEqual(reported.status_code, 200)
        self.assertEqual(reported.json()["used_bytes"], limit)
        blocked = self.client.get("/sub/" + token)
        self.assertIn(f"download={limit}; total={limit}", blocked.headers["subscription-userinfo"])
        self.assertEqual(len(base64.b64decode(blocked.text).decode().splitlines()), 1)
        self.assertTrue(base64.b64decode(blocked.text).decode().startswith("ss://"))
        page = self.client.get("/sub/" + token, headers={"Accept": "text/html"})
        self.assertIn("Лимит трафика исчерпан", page.text)
        with closing(sqlite3.connect(Path(self.tmp.name) / "panel.db")) as db:
            db.execute("UPDATE subscribers SET usage_period_start='2020-01-01T00:00:00+00:00' WHERE id=?", (subscriber_id,))
            db.commit()
        reset = self.client.get("/api/v1/subscribers", headers=headers).json()["subscribers"][0]
        self.assertEqual(reset["used_bytes"], 0)
        self.assertEqual(reset["traffic_limit_gb"], 1)
        self.assertIn("download=0; total=1073741824", self.client.get("/sub/" + token).headers["subscription-userinfo"])
        stale = self.client.put(f"/api/v1/subscribers/{subscriber_id}/usage", json={
            "used_bytes": limit, "period_start": "2020-01-01T00:00:00+00:00"}, headers=headers)
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(self.client.get(f"/api/v1/users/{subscriber_id}", headers=headers).json()["used_bytes"], 0)

    def test_user_api_rejects_invalid_fields_before_writing(self):
        headers = self.login()
        self.assertEqual(self.client.post("/api/v1/users", json={"name": "   "}, headers=headers).status_code, 422)
        self.assertEqual(self.client.post("/api/v1/users", json={"name": "Buyer", "support_url": "https://[invalid"}, headers=headers).status_code, 422)
        self.assertEqual(self.client.put("/api/v1/appearance", json={"title": "Общак", "support_url": "https://[invalid"}, headers=headers).status_code, 422)
        self.assertEqual(self.client.post("/api/v1/users", json={"name": "Buyer", "device_limit": 0}, headers=headers).status_code, 422)
        created = self.client.post("/api/v1/users", json={"name": "Buyer"}, headers=headers).json()
        self.assertEqual(self.client.put(f"/api/v1/users/{created['id']}/usage", json={
            "used_bytes": 2**63, "period_start": created["usage_period_start"]}, headers=headers).status_code, 422)


    def test_global_appearance_changes_existing_subscriptions(self):
        headers = self.login()
        first = self.client.post("/api/v1/users", json={"name": "First"}, headers=headers).json()
        second = self.client.post("/api/v1/users", json={"name": "Second"}, headers=headers).json()
        changed = self.client.put("/api/v1/appearance", json={"title": "Один заголовок", "support_url": "https://t.me/help"}, headers=headers)
        self.assertEqual(changed.status_code, 200)
        for subscriber in (first, second):
            raw = self.client.get("/sub/" + subscriber["token"])
            self.assertEqual(base64.b64decode(raw.headers["profile-title"]).decode(), "Один заголовок")
            self.assertEqual(raw.headers["support-url"], "https://t.me/help")
        self.assertEqual(self.client.post("/api/v1/users", json={"name": "Third", "title": "Own"}, headers=headers).status_code, 422)

    def test_device_limit_and_release_on_delete(self):
        headers = self.login()
        self.client.post("/api/v1/hosts/import", json={"text": json.dumps(SAMPLE)}, headers=headers)
        created = self.client.post("/api/v1/users", json={"name": "Limited", "device_limit": 1}, headers=headers).json()
        url = "/sub/" + created["token"]
        no_hwid = self.client.get(url)
        self.assertEqual(no_hwid.status_code, 403)
        self.assertEqual(no_hwid.headers["x-hwid-not-supported"], "1")
        first = self.client.get(url, headers={"x-hwid": "first-device-123", "x-device-model": "Phone"})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.headers["x-hwid-active"], "1")
        blocked = self.client.get(url, headers={"x-hwid": "second-device-456"})
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.headers["x-hwid-max-devices-reached"], "1")
        self.assertEqual(self.client.get(url, headers={"Accept": "text/html"}).status_code, 200)
        device = self.client.get(url + "/devices").json()["devices"][0]
        self.assertEqual(device["label"], "Phone")
        self.assertEqual(self.client.delete(url + f"/devices/{device['id']}").status_code, 204)
        self.assertEqual(self.client.get(url, headers={"x-hwid": "second-device-456"}).status_code, 200)

    def test_bot_settings_hide_secrets_and_require_complete_configuration(self):
        headers = self.login()
        prices = {f"{n}{suffix}": 100 * n for n in (1, 3, 6, 12) for suffix in ("", "_unlimited")}
        incomplete = self.client.put("/api/v1/bot-settings", json={"enabled": True, "prices": prices}, headers=headers)
        self.assertEqual(incomplete.status_code, 422)
        saved = self.client.put("/api/v1/bot-settings", json={"enabled": False, "prices": prices,
            "bot_token": "123:fake", "merchant_id": "merchant", "merchant_secret": "secret", "admin_telegram_id": 42}, headers=headers)
        self.assertEqual(saved.status_code, 200)
        self.assertNotIn("123:fake", str(saved.json()))
        self.assertNotIn("merchant_secret'", str(saved.json()))
        self.assertTrue(saved.json()["merchant_secret_configured"])
        enabled = self.client.put("/api/v1/bot-settings", json={"enabled": True, "prices": prices,
            "admin_telegram_id": 42}, headers=headers)
        self.assertEqual(enabled.status_code, 200)
        self.assertTrue(enabled.json()["enabled"])

    def test_sources_crud_and_delete_all_hosts(self):
        headers = self.login()

        # Create invalid interval
        bad_interval = self.client.post("/api/v1/sources", json={"name": "Bad", "url": "http://example.com/sub", "refresh_interval_minutes": 10}, headers=headers)
        self.assertEqual(bad_interval.status_code, 422)

        # Create source
        res = self.client.post("/api/v1/sources", json={"name": "Test Source", "url": "http://example.com/sub", "refresh_interval_minutes": 60}, headers=headers)
        self.assertEqual(res.status_code, 201)
        src = res.json()
        self.assertEqual(src["name"], "Test Source")
        self.assertEqual(src["refresh_interval_minutes"], 60)

        # List sources
        sources = self.client.get("/api/v1/sources", headers=headers).json()["sources"]
        self.assertEqual(len(sources), 1)

        # Update source
        upd = self.client.patch(f"/api/v1/sources/{src['id']}", json={"refresh_interval_minutes": 1440}, headers=headers)
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["refresh_interval_minutes"], 1440)

        # Import direct text hosts
        imp = self.client.post("/api/v1/hosts/import", json={"text": json.dumps(SAMPLE)}, headers=headers)
        self.assertEqual(imp.status_code, 201)
        hosts = self.client.get("/api/v1/hosts", headers=headers).json()["hosts"]
        self.assertEqual(len(hosts), 2)

        # Delete all hosts
        del_res = self.client.delete("/api/v1/hosts", headers=headers)
        self.assertEqual(del_res.status_code, 204)
        hosts = self.client.get("/api/v1/hosts", headers=headers).json()["hosts"]
        self.assertEqual(len(hosts), 0)

        # Delete source
        del_src = self.client.delete(f"/api/v1/sources/{src['id']}", headers=headers)
        self.assertEqual(del_src.status_code, 204)
        sources = self.client.get("/api/v1/sources", headers=headers).json()["sources"]
        self.assertEqual(len(sources), 0)

    def test_database_migration_adds_missing_source_id_column(self):
        old_db_path = Path(self.tmp.name) / "old_vpn.db"
        conn = sqlite3.connect(old_db_path)
        try:
            conn.execute("""
                CREATE TABLE hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    address TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    network TEXT NOT NULL,
                    security TEXT NOT NULL,
                    link TEXT NOT NULL,
                    source_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                )
            """)
            conn.commit()
        finally:
            conn.close()

        # Initializing create_app should auto-migrate old_db_path
        create_app(old_db_path, "admin", "pass")

        conn = sqlite3.connect(old_db_path)
        try:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(hosts)").fetchall()]
            self.assertIn("source_id", cols)
        finally:
            conn.close()

    def test_subscriber_web_page_contains_happ_and_incy_tabs(self):
        headers = self.login()
        created = self.client.post("/api/v1/users", json={"name": "MultiClientUser"}, headers=headers).json()
        token = created["token"]
        response = self.client.get(f"/sub/{token}", headers={"Accept": "text/html"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("HAPP", response.text)
        self.assertIn("INCY", response.text)
        self.assertIn(f"happ://add/", response.text)
        self.assertIn(f"incy://add/", response.text)
        self.assertIn("switchTab('happ')", response.text)
        self.assertIn("switchTab('incy')", response.text)
        self.assertIn("https://apps.apple.com/us/app/incy/id6756943388", response.text)
        self.assertIn("https://apps.apple.com/us/app/happ-proxy-utility/id6504287215", response.text)

    def test_camouflage_and_admin_paths(self):
        res_root = self.client.get("/")
        self.assertEqual(res_root.status_code, 200)
        self.assertIn("card", res_root.text)
        self.assertIn("orb", res_root.text)

        res_css = self.client.get("/css2")
        self.assertEqual(res_css.status_code, 200)
        self.assertIn("font-family: 'Manrope'", res_css.text)

        res_font = self.client.get("/s/manrope/v20/xn7_YHE41ni1AdIRqAuZuw1Bx9mbZk79FO_F.ttf")
        self.assertEqual(res_font.status_code, 200)

        res_admin = self.client.get("/admin")
        self.assertEqual(res_admin.status_code, 200)
        self.assertIn("login-screen", res_admin.text)

    def test_custom_secret_admin_path(self):
        app = create_app(Path(self.tmp.name) / "secret.db", "admin", hash_password("pass"), secret_admin_path="secret_path_123")
        with TestClient(app) as client:
            self.assertEqual(client.get("/admin").status_code, 404)
            res_secret = client.get("/secret_path_123")
            self.assertEqual(res_secret.status_code, 200)
            self.assertIn("login-screen", res_secret.text)


if __name__ == "__main__":
    unittest.main()
