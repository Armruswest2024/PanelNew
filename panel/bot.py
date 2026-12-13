"""Telegram sales bot for subscriptions managed by this panel."""

import asyncio
import calendar
import json
import logging
import os
import secrets
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlsplit

from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import Command
from aiogram.types import CallbackQuery, FSInputFile, InlineKeyboardButton, InlineKeyboardMarkup, Message
from platega import Platega

from .main import app  # Initialize the database schema before polling.


DB_PATH = Path(os.getenv("DATABASE_PATH", "./data/panel.db"))
PLANS = {f"{months}{suffix}": (months, suffix == "_unlimited")
         for months in (1, 3, 6, 12) for suffix in ("", "_unlimited")}
router = Router()
pending = {}
logger = logging.getLogger("obshchak.bot")


@contextmanager
def connect():
    with closing(sqlite3.connect(DB_PATH, timeout=20)) as db:
        db.row_factory = sqlite3.Row
        with db:
            yield db


def settings():
    with connect() as db:
        row = dict(db.execute("SELECT * FROM bot_settings WHERE id=1").fetchone())
        appearance = dict(db.execute("SELECT * FROM panel_settings WHERE id=1").fetchone())
    row["prices"] = json.loads(row.pop("prices_json"))
    row.update({"title": appearance["title"], "support_url": appearance["support_url"]})
    return row


def button(text, data=None, url=None):
    return InlineKeyboardButton(text=text, callback_data=data, url=url)


def keyboard(*rows):
    return InlineKeyboardMarkup(inline_keyboard=[list(row) for row in rows])


def home_keyboard():
    return keyboard((button("🛍️ Покупка/продление", "buy"),),
                    (button("🏠 Профиль", "profile"),),
                    (button("ℹ️ Информация", "info"), button("⚙️ Настройки", "settings")))


async def present(target, text, markup=None, image=None):
    picture = Path(__file__).parent / image if image else None
    if picture and picture.is_file():
        await target.answer_photo(FSInputFile(picture), caption=text, reply_markup=markup)
    else:
        await target.answer(text, reply_markup=markup)


def ensure_user(telegram_id):
    with connect() as db:
        db.execute("INSERT OR IGNORE INTO bot_users(telegram_id) VALUES (?)", (telegram_id,))


def user_subscription(telegram_id):
    with connect() as db:
        row = db.execute("""SELECT s.*,u.trial_used,u.notices_enabled FROM bot_users u
                            LEFT JOIN subscribers s ON s.id=u.subscriber_id WHERE u.telegram_id=?""", (telegram_id,)).fetchone()
    return dict(row) if row else None


def add_months(value, months):
    month_index = value.year * 12 + value.month - 1 + months
    year, month_zero = divmod(month_index, 12)
    month = month_zero + 1
    return value.replace(year=year, month=month, day=min(value.day, calendar.monthrange(year, month)[1]))


def subscription_url(token):
    public_url = os.getenv("PUBLIC_URL", "").rstrip("/")
    return f"{public_url}/sub/{token}" if public_url else ""


def issue_subscription(db, telegram_id, months=0, hours=0, unlimited=False):
    now = datetime.now(timezone.utc)
    user = db.execute("SELECT subscriber_id FROM bot_users WHERE telegram_id=?", (telegram_id,)).fetchone()
    row = db.execute("SELECT * FROM subscribers WHERE id=?", (user["subscriber_id"],)).fetchone() if user and user["subscriber_id"] else None
    start = max(now, datetime.fromisoformat(row["expires_at"])) if row and row["expires_at"] else now
    expiry = add_months(start, months) if months else start + timedelta(hours=hours)
    config = db.execute("SELECT default_device_limit FROM bot_settings WHERE id=1").fetchone()
    traffic = None if unlimited else (30 if hours else 100)
    if row:
        db.execute("""UPDATE subscribers SET expires_at=?,enabled=1,traffic_limit_gb=?,device_limit=? WHERE id=?""",
                   (expiry.isoformat(), traffic, config["default_device_limit"], row["id"]))
        token = row["token"]
    else:
        token = secrets.token_urlsafe(32)
        cursor = db.execute("""INSERT INTO subscribers(name,token,expires_at,created_at,title,
                             traffic_limit_gb,device_limit,usage_period_start) VALUES (?,?,?,?,?,?,?,?)""",
                            (f"Telegram {telegram_id}", token, expiry.isoformat(), now.isoformat(), "Общак",
                             traffic, config["default_device_limit"], now.isoformat()))
        db.execute("UPDATE bot_users SET subscriber_id=? WHERE telegram_id=?", (cursor.lastrowid, telegram_id))
    return token, expiry


def payment_client(config):
    return Platega(config["merchant_id"], config["merchant_secret"])


def payment_confirmed(status, amount, transaction_id, order_id):
    details = status.get("paymentDetails") or {}
    try:
        paid = Decimal(str(details["amount"]))
    except (KeyError, TypeError, InvalidOperation):
        return False
    return (status.get("id") == transaction_id and status.get("payload") == str(order_id) and
            status.get("status") == Platega.STATUS_CONFIRMED and
            details.get("currency") == "RUB" and paid >= Decimal(amount))


@router.message(Command("start"))
async def start(message: Message):
    ensure_user(message.from_user.id)
    config = settings()
    rows = []
    if config["offer_url"]:
        rows.append((button("📃 Публичная оферта", url=config["offer_url"]),))
    rows.append((button("🔗 Подключить", "home"),))
    await present(message, f"Добро пожаловать в {config['title']}.", keyboard(*rows), "start.jpg")


@router.message(Command("menu"))
async def menu(message: Message):
    ensure_user(message.from_user.id)
    await present(message, "Главное меню", home_keyboard(), "home.jpg")


@router.callback_query(F.data == "home")
async def home(callback: CallbackQuery):
    await callback.answer()
    await callback.message.answer("Главное меню", reply_markup=home_keyboard())


@router.callback_query(F.data == "buy")
async def buy(callback: CallbackQuery):
    await callback.answer()
    config = settings()
    rows = []
    for months in (1, 3, 6, 12):
        rows.append((button(f"{months} мес. · {config['prices'][str(months)]} ₽", f"plan:{months}"),
                     button(f"💎 Безлимит · {config['prices'][str(months)+'_unlimited']} ₽",
                            f"plan:{months}_unlimited")))
    with connect() as db:
        user = db.execute("SELECT trial_used FROM bot_users WHERE telegram_id=?", (callback.from_user.id,)).fetchone()
    if user and not user["trial_used"]:
        rows.append((button("🆓 Пробный период (3 часа)", "trial"),))
    rows.append((button("⬅️ Назад", "home"),))
    await callback.message.answer("Выберите тариф. Обычный тариф: 100 ГБ в месяц.", reply_markup=keyboard(*rows))


@router.callback_query(F.data == "trial")
async def trial(callback: CallbackQuery):
    await callback.answer()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        user = db.execute("SELECT trial_used FROM bot_users WHERE telegram_id=?", (callback.from_user.id,)).fetchone()
        if not user or user["trial_used"]:
            await callback.message.answer("Пробный период уже использован.")
            return
        db.execute("UPDATE bot_users SET trial_used=1 WHERE telegram_id=?", (callback.from_user.id,))
        token, expiry = issue_subscription(db, callback.from_user.id, hours=3)
    await callback.message.answer(f"Пробный период до {expiry:%d.%m.%Y %H:%M} UTC. Лимит 30 ГБ.\n{subscription_url(token)}")


@router.callback_query(F.data == "profile")
async def profile(callback: CallbackQuery):
    await callback.answer()
    row = user_subscription(callback.from_user.id)
    if not row or not row.get("token"):
        await callback.message.answer("Подписки пока нет.", reply_markup=keyboard((button("🛍️ Выбрать тариф", "buy"),)))
        return
    if row.get("expires_at"):
        expiry = datetime.fromisoformat(row["expires_at"])
        remaining = max(timedelta(0), expiry - datetime.now(timezone.utc))
        days = remaining.days
        expiry_str = f"{expiry:%d.%m.%Y %H:%M} UTC (Осталось: {days} дн.)"
    else:
        expiry_str = "Бессрочно"

    text = (f"🏠 Профиль\nДействует до: {expiry_str}\n"
            f"Трафик: {'без лимита' if row['traffic_limit_gb'] is None else str(row['traffic_limit_gb'])+' ГБ/мес.'}\n"
            f"{subscription_url(row['token'])}")
    await callback.message.answer(text, reply_markup=keyboard((button("🔌 Подключить подписку", "connect"),),
                                                           (button("🛍️ Продлить", "buy"), button("⬅️ Назад", "home"))))


@router.callback_query(F.data == "connect")
async def connect_link(callback: CallbackQuery):
    await callback.answer()
    row = user_subscription(callback.from_user.id)
    if row and row.get("token"):
        await callback.message.answer("Ссылка для подключения:\n" + subscription_url(row["token"]))


@router.callback_query(F.data == "info")
async def info(callback: CallbackQuery):
    await callback.answer()
    config = settings()
    rows = []
    if config["offer_url"]:
        rows.append((button("📃 Публичная оферта", url=config["offer_url"]),))
    if config["support_url"]:
        rows.append((button("💬 Поддержка", url=config["support_url"]),))
    rows += [(button("📖 Как подключить", "tutorial"),), (button("⬅️ Назад", "home"),)]
    await callback.message.answer("ℹ️ Информация", reply_markup=keyboard(*rows))


@router.callback_query(F.data == "tutorial")
async def tutorial(callback: CallbackQuery):
    await callback.answer()
    await callback.message.answer(settings()["tutorial_text"] or "Откройте свою ссылку подписки и нажмите «Добавить в Happ».",
                                  reply_markup=keyboard((button("⬅️ Назад", "info"),)))


@router.callback_query(F.data == "settings")
async def user_settings(callback: CallbackQuery):
    await callback.answer()
    with connect() as db:
        user = db.execute("SELECT notices_enabled FROM bot_users WHERE telegram_id=?", (callback.from_user.id,)).fetchone()
    enabled = bool(user and user["notices_enabled"])
    await callback.message.answer("⚙️ Настройки", reply_markup=keyboard(
        (button(f"Уведомления об окончании: {'вкл.' if enabled else 'выкл.'}", "toggle_notices"),),
        (button("⬅️ Назад", "home"),)))


@router.callback_query(F.data == "toggle_notices")
async def toggle_notices(callback: CallbackQuery):
    await callback.answer()
    with connect() as db:
        db.execute("UPDATE bot_users SET notices_enabled=1-notices_enabled WHERE telegram_id=?", (callback.from_user.id,))
    await user_settings(callback)


@router.callback_query(F.data.startswith("plan:"))
async def select_plan(callback: CallbackQuery):
    await callback.answer()
    plan = callback.data.split(":", 1)[1]
    if plan not in PLANS:
        return
    pending[callback.from_user.id] = {"mode": "promo", "plan": plan, "promo": None}
    await callback.message.answer("Если есть промокод, отправьте его сообщением.", reply_markup=keyboard(
        (button("Пропустить", "skip_promo"),), (button("⬅️ Назад", "buy"),)))


@router.callback_query(F.data == "skip_promo")
async def skip_promo(callback: CallbackQuery):
    await callback.answer()
    state = pending.get(callback.from_user.id)
    if not state or state.get("mode") != "promo":
        await callback.message.answer("Сначала выберите тариф.")
        return
    await show_payment_options(callback.message, callback.from_user.id)


def quote_price(plan, promo):
    config = settings()
    amount = config["prices"][plan]
    if promo:
        with connect() as db:
            row = db.execute("SELECT * FROM bot_promos WHERE code=?", (promo,)).fetchone()
        now = datetime.now(timezone.utc)
        if not row or (row["max_uses"] is not None and row["uses"] >= row["max_uses"]) or (
            row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= now):
            raise ValueError("Промокод недействителен")
        amount = max(1, (amount * (100 - row["discount_percent"]) + 99) // 100)
    return amount


async def show_payment_options(message, telegram_id):
    state = pending[telegram_id]
    amount = quote_price(state["plan"], state["promo"])
    months, unlimited = PLANS[state["plan"]]
    await message.answer(f"Тариф: {months} мес.{' · безлимит' if unlimited else ' · 100 ГБ/мес.'}\nК оплате: {amount} ₽",
                         reply_markup=keyboard((button("Оплатить через Platega", "pay_platega"),),
                                               (button("⬅️ Назад", "buy"),)))


@router.callback_query(F.data.in_({"pay_platega", "method:sbp", "method:crypto"}))
async def create_payment(callback: CallbackQuery):
    await callback.answer()
    if callback.data == "method:crypto":
        await callback.message.answer("Оплата криптовалютой недоступна. Выберите оплату через Platega.")
        return
    state = pending.get(callback.from_user.id)
    if not state or state.get("mode") != "promo":
        await callback.message.answer("Сначала выберите тариф.")
        return
    config = settings()
    amount = quote_price(state["plan"], state["promo"])
    with connect() as db:
        cursor = db.execute("""INSERT INTO bot_orders(telegram_id,plan_key,amount,promo_code,created_at)
                              VALUES (?,?,?,?,?)""", (callback.from_user.id, state["plan"], amount,
                                                     state["promo"], datetime.now(timezone.utc).isoformat()))
        order_id = cursor.lastrowid
    try:
        result = await asyncio.to_thread(payment_client(config).create_payment, amount, "RUB",
            Platega.METHOD_SBP_QR,
            f"Подписка {config['title']}, заказ {order_id}", payload=str(order_id),
            metadata={"userId": str(callback.from_user.id), "userName": callback.from_user.username or ""})
        transaction_id, redirect = result["transactionId"], result["redirect"]
        if urlsplit(redirect).scheme != "https":
            raise ValueError("Платёжная ссылка должна использовать HTTPS")
    except Exception as exc:
        logger.exception("Payment creation failed for order %s", order_id)
        with connect() as db:
            db.execute("UPDATE bot_orders SET status='failed' WHERE id=?", (order_id,))
        if getattr(exc, "http_code", None) == 401:
            await callback.message.answer("Platega отклонила данные магазина. Проверьте X-MerchantId и X-Secret в настройках панели.")
        else:
            await callback.message.answer("Не удалось создать платёж. Попробуйте позднее.")
        return
    with connect() as db:
        db.execute("UPDATE bot_orders SET transaction_id=?,payment_url=? WHERE id=?",
                   (transaction_id, redirect, order_id))
    pending.pop(callback.from_user.id, None)
    await callback.message.answer("Откройте платёжную страницу, затем нажмите «Проверить оплату».",
        reply_markup=keyboard((button("Открыть Platega", url=redirect),), (button("Проверить оплату", f"check:{order_id}"),)))


@router.callback_query(F.data.startswith("check:"))
async def check_payment(callback: CallbackQuery):
    await callback.answer()
    try:
        order_id = int(callback.data.split(":", 1)[1])
    except ValueError:
        return
    with connect() as db:
        order = db.execute("SELECT * FROM bot_orders WHERE id=? AND telegram_id=?", (order_id, callback.from_user.id)).fetchone()
    if not order or not order["transaction_id"]:
        await callback.message.answer("Заказ не найден.")
        return
    if order["status"] == "fulfilled":
        row = user_subscription(callback.from_user.id)
        await callback.message.answer("Подписка активна:\n" + subscription_url(row["token"]))
        return
    try:
        result = await asyncio.to_thread(payment_client(settings()).get_payment_status, order["transaction_id"])
    except Exception:
        logger.exception("Payment status failed for order %s", order_id)
        await callback.message.answer("Проверка временно недоступна. Повторите позже.")
        return
    if not payment_confirmed(result, order["amount"], order["transaction_id"], order_id):
        await callback.message.answer("Оплата пока не подтверждена.",
            reply_markup=keyboard((button("Проверить ещё раз", f"check:{order_id}"),)))
        return
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        fresh = db.execute("SELECT * FROM bot_orders WHERE id=?", (order_id,)).fetchone()
        if fresh["status"] != "fulfilled":
            months, unlimited = PLANS[fresh["plan_key"]]
            token, expiry = issue_subscription(db, fresh["telegram_id"], months=months, unlimited=unlimited)
            db.execute("UPDATE bot_orders SET status='fulfilled',fulfilled_at=? WHERE id=?",
                       (datetime.now(timezone.utc).isoformat(), order_id))
            if fresh["promo_code"]:
                db.execute("UPDATE bot_promos SET uses=uses+1 WHERE code=?", (fresh["promo_code"],))
        else:
            row = db.execute("SELECT s.token,s.expires_at FROM bot_users u JOIN subscribers s ON s.id=u.subscriber_id WHERE u.telegram_id=?",
                             (callback.from_user.id,)).fetchone()
            token = row["token"]
            expiry = datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None
    if expiry is not None:
        await callback.message.answer(f"Оплата подтверждена. Подписка до {expiry:%d.%m.%Y %H:%M} UTC.\n{subscription_url(token)}")
    else:
        await callback.message.answer(f"Оплата подтверждена. Подписка бессрочная.\n{subscription_url(token)}")


def admin_menu():
    return keyboard((button("🎟 Промокоды", "admin:promos"), button("💰 Цены", "admin:prices")),
                    (button("📣 Рассылка", "admin:broadcast"), button("✉️ Личное сообщение", "admin:personal")),
                    (button("🎁 Подарить подписку", "admin:gift"),),
                    (button("📃 Оферта", "admin:offer"), button("📖 Как подключить", "admin:tutorial")),
                    (button("📊 Статистика", "admin:stats"),))


def is_admin(telegram_id):
    return telegram_id == settings()["admin_telegram_id"]


@router.message(Command("admin"))
async def admin(message: Message):
    if is_admin(message.from_user.id):
        await message.answer("Управление ботом", reply_markup=admin_menu())


@router.callback_query(F.data.startswith("admin:"))
async def admin_actions(callback: CallbackQuery):
    await callback.answer()
    if not is_admin(callback.from_user.id):
        return
    action = callback.data.split(":", 1)[1]
    if action == "promos":
        with connect() as db:
            promos = db.execute("SELECT * FROM bot_promos ORDER BY code").fetchall()
        lines = [f"{p['code']}: {p['discount_percent']}%, {p['uses']}/{p['max_uses'] or '∞'}" for p in promos]
        await callback.message.answer("Промокоды:\n" + ("\n".join(lines) or "пока нет"),
            reply_markup=keyboard((button("Добавить", "admin:promo_add"), button("Удалить", "admin:promo_delete")),))
    elif action == "prices":
        config = settings()
        await callback.message.answer("Цены: " + ", ".join(f"{k}: {v} ₽" for k, v in config["prices"].items()) +
                                      "\nМеняйте их в разделе «Телеграм бот» панели.")
    elif action == "stats":
        with connect() as db:
            users = db.execute("SELECT COUNT(*) FROM bot_users").fetchone()[0]
            paid = db.execute("SELECT COUNT(*),COALESCE(SUM(amount),0) FROM bot_orders WHERE status='fulfilled'").fetchone()
        await callback.message.answer(f"Пользователей: {users}\nОплаченных заказов: {paid[0]}\nСумма заказов: {paid[1]} ₽")
    else:
        instructions = {
            "broadcast": "Отправьте текст для рассылки всем пользователям бота.",
            "personal": "Отправьте: Telegram_ID текст сообщения",
            "gift": "Отправьте: Telegram_ID число_дней (1, 7 или 30)",
            "offer": "Отправьте новую ссылку оферты (https://...).",
            "tutorial": "Отправьте новый текст инструкции.",
            "promo_add": "Отправьте: КОД СКИДКА_ПРОЦЕНТОВ МАКС_ИСПОЛЬЗОВАНИЙ ДАТА_ГГГГ-ММ-ДД (или - для без ограничения)",
            "promo_delete": "Отправьте код промокода для удаления.",
        }
        if action in instructions:
            pending[callback.from_user.id] = {"mode": "admin:" + action}
            await callback.message.answer(instructions[action])


@router.message(F.text)
async def text_input(message: Message):
    telegram_id = message.from_user.id
    state = pending.get(telegram_id)
    if not state:
        return
    mode = state["mode"]
    if mode == "promo":
        code = message.text.strip().upper()
        try:
            quote_price(state["plan"], code)
        except ValueError as exc:
            await message.answer(str(exc))
            return
        state["promo"] = code
        await show_payment_options(message, telegram_id)
        return
    if not mode.startswith("admin:") or not is_admin(telegram_id):
        return
    action = mode.split(":", 1)[1]
    try:
        if action == "broadcast":
            with connect() as db:
                targets = [r[0] for r in db.execute("SELECT telegram_id FROM bot_users")]
            sent = 0
            for target in targets:
                try:
                    await message.bot.send_message(target, message.text)
                    sent += 1
                except Exception:
                    logger.warning("Broadcast failed for Telegram %s", target)
                await asyncio.sleep(0.05)
            result = f"Отправлено: {sent}/{len(targets)}"
        elif action == "personal":
            target, text = message.text.split(" ", 1)
            await message.bot.send_message(int(target), text)
            result = "Сообщение отправлено."
        elif action == "gift":
            target, days = map(int, message.text.split())
            if days not in (1, 7, 30):
                raise ValueError("Доступны 1, 7 или 30 дней")
            ensure_user(target)
            with connect() as db:
                token, _ = issue_subscription(db, target, hours=days * 24)
            await message.bot.send_message(target, "Вам подарена подписка:\n" + subscription_url(token))
            result = "Подписка выдана."
        elif action == "offer":
            url = message.text.strip()
            if urlsplit(url).scheme != "https" or not urlsplit(url).hostname:
                raise ValueError("Нужна полная HTTPS-ссылка")
            with connect() as db:
                db.execute("UPDATE bot_settings SET offer_url=? WHERE id=1", (url,))
            result = "Ссылка оферты сохранена."
        elif action == "tutorial":
            if len(message.text) > 4000:
                raise ValueError("Не более 4000 символов")
            with connect() as db:
                db.execute("UPDATE bot_settings SET tutorial_text=? WHERE id=1", (message.text,))
            result = "Инструкция сохранена."
        elif action == "promo_add":
            code, percent, maximum, date = message.text.upper().split()
            if not code.isascii() or not code.isalnum() or len(code) > 32 or not 1 <= int(percent) <= 99:
                raise ValueError("Неверный код или процент")
            max_uses = None if maximum == "-" else int(maximum)
            if max_uses is not None and max_uses < 1:
                raise ValueError("Максимум должен быть положительным")
            expires = None if date == "-" else datetime.fromisoformat(date).replace(tzinfo=timezone.utc).isoformat()
            with connect() as db:
                db.execute("INSERT INTO bot_promos(code,discount_percent,max_uses,expires_at) VALUES (?,?,?,?)",
                           (code, int(percent), max_uses, expires))
            result = "Промокод добавлен."
        elif action == "promo_delete":
            with connect() as db:
                db.execute("DELETE FROM bot_promos WHERE code=?", (message.text.strip().upper(),))
            result = "Промокод удалён."
        else:
            return
    except (ValueError, sqlite3.Error, LookupError) as exc:
        await message.answer(f"Не удалось выполнить действие: {exc}")
        return
    pending.pop(telegram_id, None)
    await message.answer(result, reply_markup=admin_menu())


async def notices(bot):
    now = datetime.now(timezone.utc)
    with connect() as db:
        rows = db.execute("""SELECT u.telegram_id,s.expires_at,u.last_notice FROM bot_users u
                             JOIN subscribers s ON s.id=u.subscriber_id WHERE u.notices_enabled=1 AND s.enabled=1""").fetchall()
    for row in rows:
        if not row["expires_at"]:
            continue
        expiry = datetime.fromisoformat(row["expires_at"])
        if timedelta(0) < expiry - now <= timedelta(days=3) and row["last_notice"] != now.date().isoformat():
            try:
                await bot.send_message(row["telegram_id"], f"Подписка заканчивается {expiry:%d.%m.%Y}. Продлите её в меню бота.")
                with connect() as db:
                    db.execute("UPDATE bot_users SET last_notice=? WHERE telegram_id=?", (now.date().isoformat(), row["telegram_id"]))
            except Exception:
                logger.warning("Expiry notice failed for Telegram %s", row["telegram_id"])
            await asyncio.sleep(0.05)


async def watch_settings(dispatcher, active_token, bot):
    while True:
        await asyncio.sleep(15)
        current = settings()
        if not current["enabled"] or current["bot_token"] != active_token:
            await dispatcher.stop_polling()
            return
        await notices(bot)


async def main():
    logging.basicConfig(level=logging.INFO)
    while True:
        config = settings()
        if not config["enabled"] or not config["bot_token"]:
            await asyncio.sleep(10)
            continue
        bot = Bot(config["bot_token"])
        dispatcher = Dispatcher()
        dispatcher.include_router(router)
        watcher = asyncio.create_task(watch_settings(dispatcher, config["bot_token"], bot))
        try:
            await dispatcher.start_polling(bot)
        except Exception:
            logger.exception("Bot polling failed; retrying")
            await asyncio.sleep(10)
        finally:
            watcher.cancel()
            await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
