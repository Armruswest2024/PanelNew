# RuGlobalNet

Панель для публикации VPN-подписок (VLESS) из уже купленных Xray-профилей. С сайта-заглушки (маскировки) открывается секретная админка; подписки продаются через Telegram-бота с оплатой (Platega).

## Установка (новый VPS, Ubuntu/Debian)

```bash
git clone https://github.com/Armruswest2024/PanelNew.git /opt/vpn-panel && cd /opt/vpn-panel
sudo chmod +x install.sh
sudo ./install.sh
```

Скрипт сам: запросит домен, логин, пароль и секретный путь админки → установит Nginx → выпустит SSL-сертификат Let's Encrypt → запустит сервисы. Всё, готово.

> Перед установкой направьте DNS A-запись домена на IP вашего сервера.

## Обновление

```bash
cd /opt/vpn-panel
git pull
systemctl restart vpn-panel vpn-bot
```

> База данных хранится в `/opt/vpn-panel/data/panel.db` и при `git pull` не затрагивается.

## Удаление

```bash
systemctl stop vpn-panel vpn-bot
systemctl disable vpn-panel vpn-bot
rm /etc/systemd/system/vpn-panel.service /etc/systemd/system/vpn-bot.service
rm -f /etc/nginx/sites-enabled/vpn-panel /etc/nginx/sites-available/vpn-panel
systemctl daemon-reload
systemctl reload nginx
rm -rf /opt/vpn-panel
```
