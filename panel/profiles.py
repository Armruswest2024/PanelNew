import base64
import json
import re
from copy import deepcopy
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlparse


def download_subscription_url(url: str) -> str:
    """Скачать текст по ссылке (быстрый URL) с безопасным экранированием."""
    safe_url = quote(url, safe=":/?#[]@!$&'()*+,;=")
    try:
        import aiohttp
    except ImportError:
        raise RuntimeError("Скачивание требует aiohttp: pip install aiohttp")
    headers = {"User-Agent": "v2rayN/6.0"}
    async def _fetch():
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), headers=headers) as sess:
            async with sess.get(safe_url) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Не удалось скачать: HTTP {resp.status}")
                text = await resp.text(errors="replace")
                if not isinstance(text, str):
                    text = str(text)
                try:
                    return text.encode("utf-8")[:1024 * 1024].decode("utf-8", errors="replace")
                except Exception as e:
                    raise RuntimeError(f"UTF-8 decode error: {type(e).__name__}") from e
    import asyncio
    return asyncio.run(_fetch())


def download_subscription_fast(url: str) -> str:
    """Скачать текст по ссылке (быстрый URL) с базовой проверкой и безопасным экранированием."""
    safe_url = quote(url, safe=":/?#[]@!$&'()*+,;=")
    try:
        import aiohttp
    except ImportError:
        raise RuntimeError("Скачивание требует aiohttp: pip install aiohttp")
    headers = {"User-Agent": "v2rayN/6.0"}
    async def _fetch():
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30), headers=headers) as sess:
            async with sess.get(safe_url) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"Не удалось скачать: HTTP {resp.status}")
                text = await resp.text(errors="replace")
                if not isinstance(text, str):
                    text = str(text)
                # Округлить Unicode-размер
                try:
                    return text.encode("utf-8")[:1024 * 1024].decode("utf-8", errors="replace")
                except Exception as e:
                    raise RuntimeError(f"UTF-8 decode error: {type(e).__name__}") from e
    import asyncio
    return asyncio.run(_fetch())


def parseProfilesBatch(urls: list[str]) -> list[dict]:
    """
    Обработать список исходников: URL, vless://, Base64-строки или Xray JSON.
    Возвращает объединённый список профилей VLESS из всех источников, без дубликатов по имени/адресу/порту.
    """
    sources = []
    for src in urls:
        if not src or not src.strip():
            continue
        src = src.strip()
        if (src.startswith("http://") or src.startswith("https://")) and "vless://" not in src:
            try:
                sources.append(("url", src, download_subscription_url(src)))
            except Exception as e:
                sources.append(("url", src, str(e)))
        elif src.lower().startswith(("base64:", "base64:")):
            try:
                # Допускаем окончания с и без =
                b64 = src[len("base64:"):]
                b64 = b64.rstrip("=")
                data = base64.b64decode(b64, validate=True).decode("utf-8", errors="replace")
                sources.append(("base64", src, data))
            except Exception as e:
                sources.append(("base64", src, str(e)))
        elif src.lower().startswith("vless://"):
            sources.append(("vless", src, src))
        else:
            try:
                json.loads(src)
                sources.append(("json", src, src))
            except json.JSONDecodeError:
                sources.append(("raw", src, src))
    profiles_all = []
    # Собрать все профили с именами-хэшами, чтобы гарантировать уникальность
    flat_profiles = []
    for kind, source, text in sources:
        try:
            profs = parse_profiles_list(text, kind=kind)
        except Exception as e:
            continue
        for p in profs:
            # Сохраним расширённое имя для логирования (для дебага)
            if "name" in p:
                p["source_name"] = p["name"]
            flat_profiles.append(p)
    # Сгруппировать по имени+адресу+порту, для дублей оставляем первый
    seen = {}
    for p in flat_profiles:
        key = tuple(sorted((p.get("name"), p.get("address"), p.get("port")))
                    if isinstance(p, dict) else ())
        if not key:
            continue
        if key not in seen:
            seen[key] = p
            profiles_all.append(p)
    return profiles_all


def parse_profiles_list(text: str, kind: str = "unknown") -> list[dict]:
    """Сокращённая версия до исходного parse_profiles из panelvpn. Дополнительные поля не добавляем."""
    # Если текст в base64, пытаемся раскодировать
    try:
        clean_text = "".join(text.split())
        missing_padding = len(clean_text) % 4
        if missing_padding:
            clean_text += "=" * (4 - missing_padding)
        decoded = base64.b64decode(clean_text, validate=True).decode("utf-8")
        if "vless://" in decoded or decoded.lstrip().startswith("{"):
            text = decoded
    except Exception:
        pass

    if kind == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Неверный JSON: {exc.msg}") from exc
    else:
        # Пытаемся распарсить как VLESS-ссылки, если это не JSON
        lines = text.splitlines()
        vless_nodes = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("vless://"):
                try:
                    parsed = urlparse(line)
                    uid = parsed.username or ""
                    addr = parsed.hostname or ""
                    port = parsed.port or 443
                    query_str = parsed.query or ""
                    tag_raw = parsed.fragment or ""
                    tag = unquote(tag_raw) if tag_raw else ""

                    if not uid or not addr:
                        m = re.match(r'^vless://([^@]+)@(\[[^\]]+\]|[^:]+):(\d+)(?:\?(.*?))?(?:#(.*))?$', line, re.IGNORECASE)
                        if m:
                            uid = m.group(1)
                            addr = m.group(2)
                            port = int(m.group(3))
                            query_str = m.group(4) or ""
                            tag_raw = m.group(5) or ""
                            tag = unquote(tag_raw) if tag_raw else ""
                            if addr.startswith("[") and addr.endswith("]"):
                                addr = addr[1:-1]

                    if not uid or not addr:
                        continue

                    params = dict(parse_qsl(query_str, keep_blank_values=True)) if query_str else {}

                    network = (params.get("type") or params.get("net") or params.get("headerType") or "tcp").lower()
                    security = (params.get("security") or "none").lower()
                    encryption = params.get("encryption") or "none"
                    flow = params.get("flow") or ""

                    user_obj = {"id": uid}
                    if flow:
                        user_obj["flow"] = flow
                    if encryption:
                        user_obj["encryption"] = encryption

                    stream_settings = {
                        "network": network,
                        "security": security,
                    }

                    if security == "reality":
                        fp = params.get("fp") or params.get("fingerprint")
                        reality = {}
                        for k, v in [("serverName", params.get("sni")), ("publicKey", params.get("pbk")),
                                     ("fingerprint", fp), ("shortId", params.get("sid")),
                                     ("spiderX", params.get("spx"))]:
                            if v:
                                reality[k] = v
                        stream_settings["realitySettings"] = reality
                    elif security == "tls":
                        tls = {}
                        if params.get("sni"):
                            tls["serverName"] = params.get("sni")
                        if params.get("alpn"):
                            tls["alpn"] = [x.strip() for x in params.get("alpn").split(",") if x.strip()]
                        fp = params.get("fp") or params.get("fingerprint")
                        if fp:
                            tls["fingerprint"] = fp
                        stream_settings["tlsSettings"] = tls

                    if network == "ws":
                        ws = {}
                        if params.get("host"):
                            ws["host"] = params.get("host")
                            ws["headers"] = {"Host": params.get("host")}
                        if params.get("path"):
                            ws["path"] = params.get("path")
                        stream_settings["wsSettings"] = ws
                    elif network == "grpc":
                        grpc = {}
                        if params.get("serviceName"):
                            grpc["serviceName"] = params.get("serviceName")
                        if params.get("authority"):
                            grpc["authority"] = params.get("authority")
                        stream_settings["grpcSettings"] = grpc
                    elif network == "xhttp":
                        xhttp = {}
                        if params.get("host"):
                            xhttp["host"] = params.get("host")
                        if params.get("path"):
                            xhttp["path"] = params.get("path")
                        if params.get("mode"):
                            xhttp["mode"] = params.get("mode")
                        stream_settings["xhttpSettings"] = xhttp

                    outbound = {
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": addr,
                                "port": int(port),
                                "users": [user_obj],
                            }]
                        },
                        "streamSettings": stream_settings,
                    }

                    name = tag or addr
                    node = {
                        "name": name,
                        "address": addr,
                        "port": int(port),
                        "network": network,
                        "security": security,
                        "outbound": outbound,
                        "source": {"remarks": name, "outbound": outbound},
                        "link": line,
                    }
                    vless_nodes.append(node)
                except Exception:
                    continue
        if vless_nodes:
            return vless_nodes
        data = {"outbounds": []}

    if not isinstance(data, dict) or not isinstance(data.get("outbounds"), list):
        raise ValueError("Нужен JSON-конфиг Xray с массивом outbounds или список VLESS-ссылок")
    
    found_vless = []
    for outbound in data.get("outbounds", []):
        if not isinstance(outbound, dict):
            continue
        # ... (оставляем логику обработки JSON как была ниже)
        protocol = outbound.get("protocol")
        if protocol in ("freedom", "blackhole", "dns"):
            continue
        if protocol != "vless":
            raise ValueError(f"Пока поддерживается только VLESS; найден {protocol or 'пустой протокол'}")
        # ...
        stream = outbound.get("streamSettings") or {}
        network = stream.get("network", "tcp")
        security = stream.get("security", "none")
        settings = outbound.get("settings") or {}
        destinations = settings.get("vnext") or []
        if not destinations and settings.get("address"):
            destinations = [{"address": settings.get("address"), "port": settings.get("port"), "users": [settings]}]
        if len(destinations) != 1 or len(destinations[0].get("users") or []) != 1:
            continue
        destination = destinations[0]
        user = destination["users"][0]
        address, port, uid = destination.get("address"), destination.get("port"), user.get("id")
        
        tag = outbound.get("tag") or address
        profiles = [{
            "name": tag,
            "address": address,
            "port": port,
            "network": network,
            "security": security,
            "outbound": outbound.copy(),
            "source": data.copy(),
        }]
        found_vless.extend(profiles)
    
    if not found_vless:
        raise ValueError("В конфиге нет VLESS-подключений")
    return found_vless


def parse_profiles_batch(texts: str | list) -> list[dict]:
    """
    Парсить один текст (JSON/URL/vless/base64) или список.
    Возвращает список профилей VLESS для дальнейшей вставки (использовать vless_link).
    """
    if isinstance(texts, str):
        texts = [texts]
    outbounds = []
    for src in texts:
        if not src or not src.strip():
            continue
        src = src.strip()
        if (src.lower().startswith("http://") or src.lower().startswith("https://")) and "vless" not in src:
            data = download_subscription_fast(src)
            try:
                outbounds.extend(extract_outbounds_from_data(data))
            except Exception as e:
                continue
        else:
            data = src
            try:
                outbounds.extend(extract_outbounds_from_data(json.loads(data)))
            except Exception:
                # Пробуем как vless://raw
                def extract_vless(link):
                    m = re.match(r'^vless://([^@]+)@([^:]+):(\d+)(\?.*?)?(#.*)?$', link, re.IGNORECASE)
                    if not m: return None
                    hid, addr, port, q, tag = m.groups()
                    ps = (tag or addr).split("#", 1)[0] if tag else addr
                    return outbounds_from_vless(hid, addr, int(port), q, ps)
                vless = extract_vless(data)
                if vless:
                    outbounds.append(vless)
    return outbounds


def parse_profiles(text: str) -> list[dict]:
    """Extract VLESS hosts from one Xray client configuration."""
    try:
        source = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Неверный JSON: {exc.msg}") from exc
    if not isinstance(source, dict) or not isinstance(source.get("outbounds"), list):
        raise ValueError("Нужен JSON-конфиг Xray с массивом outbounds")

    profiles = []
    for outbound in source["outbounds"]:
        if not isinstance(outbound, dict):
            continue
        protocol = outbound.get("protocol")
        if protocol in ("freedom", "blackhole", "dns"):
            continue
        if protocol != "vless":
            raise ValueError(f"Пока поддерживается только VLESS; найден {protocol or 'пустой протокол'}")
        stream = outbound.get("streamSettings") or {}
        network = stream.get("network", "tcp")
        security = stream.get("security", "none")
        if network not in ("xhttp", "grpc", "tcp", "ws") or security not in ("reality", "tls"):
            raise ValueError(f"Неподдерживаемый VLESS: transport={network}, security={security}")
        settings = outbound.get("settings") or {}
        destinations = settings.get("vnext") or []
        if not destinations and settings.get("address"):
            destinations = [{"address": settings.get("address"), "port": settings.get("port"), "users": [settings]}]
        if len(destinations) != 1 or len(destinations[0].get("users") or []) != 1:
            raise ValueError("Каждый VLESS outbound должен содержать ровно один адрес и одного пользователя")
        destination = destinations[0]
        user = destination["users"][0]
        address, port, uid = destination.get("address"), destination.get("port"), user.get("id")
        if not isinstance(address, str) or not address or not isinstance(port, int) or not 1 <= port <= 65535 or not isinstance(uid, str) or not uid:
            raise ValueError("У VLESS outbound неверный address, port или id")
        tag = outbound.get("tag") or address
        remark = source.get("remarks")
        name = f"{remark} · {tag}" if isinstance(remark, str) and remark.strip() else tag
        profiles.append({"name": name, "address": address, "port": port, "network": network, "security": security,
                         "outbound": outbound.copy(), "source": source.copy()})
    if not profiles:
        raise ValueError("В конфиге нет VLESS-подключений")
    return profiles


def vless_link(profile: dict) -> str:
    outbound = profile["outbound"]
    stream = outbound.get("streamSettings") or {}
    destination = (outbound.get("settings") or {}).get("vnext")
    if destination:
        user = destination[0]["users"][0]
    else:
        user = outbound["settings"]
    network = profile["network"]
    security = profile["security"]
    fields = [("encryption", user.get("encryption") or "none"), ("security", security), ("type", network)]
    if user.get("flow"):
        fields.append(("flow", user["flow"]))
    if security == "reality":
        reality = stream.get("realitySettings") or {}
        for key, value in (("sni", reality.get("serverName")), ("fp", reality.get("fingerprint")),
                           ("pbk", reality.get("publicKey")), ("sid", reality.get("shortId")),
                           ("spx", reality.get("spiderX"))):
            if value:
                fields.append((key, value))
    else:
        tls = stream.get("tlsSettings") or {}
        for key, value in (("sni", tls.get("serverName")),
                           ("fp", tls.get("fingerprint")),
                           ("alpn", ",".join(tls.get("alpn", [])))):
            if value:
                fields.append((key, value))
    if network == "xhttp":
        transport = stream.get("xhttpSettings") or {}
    elif network == "grpc":
        transport = stream.get("grpcSettings") or {}
    elif network == "ws":
        transport = stream.get("wsSettings") or {}
    else:  # tcp
        transport = stream.get("tcpSettings") or {}
    if network in ("xhttp", "ws"):
        host = transport.get("host") or (transport.get("headers") or {}).get("Host")
        if host:
            fields.append(("host", host))
        if transport.get("path"):
            fields.append(("path", transport["path"]))
        if network == "xhttp" and transport.get("mode"):
            fields.append(("mode", transport["mode"]))
    elif network == "grpc":
        for key in ("serviceName", "authority"):
            if transport.get(key):
                fields.append((key, transport[key]))
    address = profile["address"]
    if ":" in address and not address.startswith("["):
        address = f"[{address}]"
    query = urlencode(fields, quote_via=quote)
    return f"vless://{quote(user['id'], safe='')}@{address}:{profile['port']}?{query}#{quote(profile['name'], safe='')}"
