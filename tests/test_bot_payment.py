import asyncio
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


sdk = types.ModuleType("platega")


class Platega:
    METHOD_SBP_QR = 2
    METHOD_CRYPTO = 13
    STATUS_CONFIRMED = "CONFIRMED"


sdk.Platega = Platega
sys.modules.setdefault("platega", sdk)

database_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_PATH"] = str(Path(database_dir.name) / "panel.db")

from panel import bot


class Message:
    def __init__(self):
        self.sent = []

    async def answer(self, text, reply_markup=None):
        self.sent.append((text, reply_markup))


class Callback:
    def __init__(self, data, user_id=983271):
        self.data = data
        self.from_user = types.SimpleNamespace(id=user_id, username="buyer")
        self.message = Message()

    async def answer(self):
        pass


class PaymentTests(unittest.TestCase):
    def setUp(self):
        bot.pending.clear()
        bot.ensure_user(983271)
        bot.pending[983271] = {"mode": "promo", "plan": "1", "promo": None}
        self.config = {"merchant_id": "example", "merchant_secret": "example", "title": "Общак"}

    def test_only_platega_payment_is_offered(self):
        message = Message()
        with patch.object(bot, "quote_price", return_value=100):
            asyncio.run(bot.show_payment_options(message, 983271))
        buttons = [button for row in message.sent[0][1].inline_keyboard for button in row]
        self.assertEqual([button.callback_data for button in buttons if button.callback_data != "buy"],
                         ["pay_platega"])
        self.assertIn("Platega", buttons[0].text)

    def test_platega_payment_uses_sbp_and_returns_link(self):
        class Client:
            def create_payment(self, amount, currency, method, description, **kwargs):
                self.payment_request = (amount, currency, method, description, kwargs)
                return {"transactionId": "payment-123", "redirect": "https://app.platega.io/pay/123"}

        client = Client()
        callback = Callback("pay_platega")
        with patch.object(bot, "settings", return_value=self.config), \
             patch.object(bot, "quote_price", return_value=100), \
             patch.object(bot, "payment_client", return_value=client):
            asyncio.run(bot.create_payment(callback))
        self.assertEqual(client.payment_request[:3], (100, "RUB", 2))
        self.assertTrue(client.payment_request[4]["payload"].isdigit())
        buttons = [button for row in callback.message.sent[-1][1].inline_keyboard for button in row]
        self.assertEqual(buttons[0].url, "https://app.platega.io/pay/123")
        self.assertIn("Platega", buttons[0].text)

    def test_bad_merchant_id_explains_rejection_and_closes_order(self):
        class RejectedClient:
            def create_payment(self, *args, **kwargs):
                error = Exception("X-MerchantId is not valid.")
                error.http_code = 401
                raise error

        callback = Callback("pay_platega")
        with patch.object(bot, "settings", return_value=self.config), \
             patch.object(bot, "quote_price", return_value=100), \
             patch.object(bot, "payment_client", return_value=RejectedClient()):
            asyncio.run(bot.create_payment(callback))
        self.assertIn("X-MerchantId", callback.message.sent[-1][0])
        with bot.connect() as db:
            order = db.execute("SELECT status FROM bot_orders ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(order["status"], "failed")


if __name__ == "__main__":
    unittest.main()
