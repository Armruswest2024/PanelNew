#!/usr/bin/env bash
set -euo pipefail
umask 022

INSTALL_DIR="/opt/vpn-panel"
SERVICE_USER="vpnpanel"

echo "=== Автоматическая установка VPN-панели с SSL и маскировкой (Ubuntu / Debian VPS) ==="

if [[ $EUID -ne 0 ]]; then
   echo "Ошибка: Этот скрипт должен выполняться с правами root (sudo)." >&2
   exit 1
fi

# 1. Запрос параметров
read -r -p "Домен вашего сервера (например, panel.domain.com): " DOMAIN
if [[ -z "$DOMAIN" ]]; then
    echo "Ошибка: Домен обязателен для автоматической настройки SSL!" >&2
    exit 1
fi

read -r -p "Логин администратора панели [adm_manager]: " ADMIN_USER
ADMIN_USER=${ADMIN_USER:-adm_manager}

while true; do
    read -rs -p "Пароль администратора (мин. 12 символов): " ADMIN_PASS
    echo
    if [[ ${#ADMIN_PASS} -ge 12 ]]; then
        break
    fi
    echo "Пароль слишком короткий! Минимум 12 символов." >&2
done

# Генерация случайного секретного пути из 10 символов
DEFAULT_SECRET_PATH=$(python3 -c "import secrets; print(secrets.token_hex(5))" 2>/dev/null || echo "mgr_$(date +%s | tail -c 6)")
echo "Сгенерирован секретный путь админки: ${DEFAULT_SECRET_PATH}"
read -r -p "Секретный путь для входа в админку [${DEFAULT_SECRET_PATH}]: " SECRET_ADMIN_PATH
SECRET_ADMIN_PATH=${SECRET_ADMIN_PATH:-$DEFAULT_SECRET_PATH}
SECRET_ADMIN_PATH=$(echo "$SECRET_ADMIN_PATH" | sed 's/^\///;s/\/$//')

read -r -p "Email для уведомлений SSL Let's Encrypt (Enter для пропуска): " SSL_EMAIL

read -r -p "Порт внутреннего веб-сервера [8000]: " PANEL_PORT
PANEL_PORT=${PANEL_PORT:-8000}

read -r -p "Токен Telegram-бота (необязательно, Enter чтобы пропустить): " BOT_TOKEN

PUBLIC_URL="https://${DOMAIN}"

# 2. Установка системных зависимостей, Nginx и Certbot
echo "--> Обновление пакетов и установка Nginx, Certbot и системных зависимостей..."
apt-get -o Dpkg::Lock::Timeout=600 update
apt-get -o Dpkg::Lock::Timeout=600 install -y python3 python3-venv python3-pip curl git sqlite3 nginx certbot python3-certbot-nginx

# 3. Создание системного пользователя
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    echo "--> Создание системного пользователя $SERVICE_USER..."
    useradd -r -m -d "$INSTALL_DIR" -s /bin/bash "$SERVICE_USER"
fi

# 4. Копирование/подготовка файлов в /opt/vpn-panel
echo "--> Копирование файлов проекта в $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$SCRIPT_DIR" != "$INSTALL_DIR" ]]; then
    cp -r "$SCRIPT_DIR"/* "$INSTALL_DIR"/
fi

cd "$INSTALL_DIR"

# 5. Создание venv и установка Python-зависимостей
echo "--> Настройка Git safe.directory..."
git config --global --add safe.directory "$INSTALL_DIR" || true
sudo -u "$SERVICE_USER" git config --global --add safe.directory "$INSTALL_DIR" 2>/dev/null || true

# Установка прав и зависимостей
echo "--> Проверка/скачивание Xray-core..."
mkdir -p "$INSTALL_DIR/panel/harvester/bin"
if [ ! -f "$INSTALL_DIR/panel/harvester/bin/xray" ]; then
    wget -qO /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip
    unzip -q /tmp/xray.zip -d /tmp/xray_temp
    mv /tmp/xray_temp/xray "$INSTALL_DIR/panel/harvester/bin/xray"
    mv /tmp/xray_temp/geoip.dat "$INSTALL_DIR/panel/harvester/bin/geoip.dat"
    mv /tmp/xray_temp/geosite.dat "$INSTALL_DIR/panel/harvester/bin/geosite.dat"
    rm -rf /tmp/xray.zip /tmp/xray_temp
fi
chmod +x "$INSTALL_DIR/panel/harvester/bin/xray" || true

echo "--> Создание Python виртуального окружения (venv)..."
python3 -m venv venv
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip -q
if [[ -f "requirements.txt" ]]; then
    echo "--> Установка зависимостей из requirements.txt..."
    "$INSTALL_DIR/venv/bin/pip" install -r requirements.txt -q
else
    echo "--> Установка базовых библиотек Python..."
    "$INSTALL_DIR/venv/bin/pip" install fastapi uvicorn pydantic aiogram aiohttp pyjwt scrypt requests -q
fi
if [[ -f "install_platega_sdk.py" ]]; then
    echo "--> Установка Platega SDK..."
    "$INSTALL_DIR/venv/bin/python3" install_platega_sdk.py || echo "Предупреждение: Не удалось установить Platega SDK." >&2
fi

# 6. Хеширование пароля и запись файла .env
echo "--> Генерация хеша пароля администратора..."
ADMIN_PASS_HASH=$("$INSTALL_DIR/venv/bin/python3" -c "import sys; from panel.security import hash_password; print(hash_password(sys.argv[1]))" "$ADMIN_PASS")

mkdir -p "$INSTALL_DIR/data"
cat > "$INSTALL_DIR/.env" <<EOF
ADMIN_USERNAME=${ADMIN_USER}
ADMIN_PASSWORD_HASH=${ADMIN_PASS_HASH}
PANEL_PORT=${PANEL_PORT}
PUBLIC_URL=${PUBLIC_URL}
BOT_TOKEN=${BOT_TOKEN}
SECRET_ADMIN_PATH=${SECRET_ADMIN_PATH}
DB_PATH=${INSTALL_DIR}/data/panel.db
EOF

chmod 600 "$INSTALL_DIR/.env"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"

# 7. Настройка Nginx обратного прокси
echo "--> Настройка Nginx для домена ${DOMAIN}..."
cat > /etc/nginx/sites-available/vpn-panel <<EOF
server {
    listen 80;
    server_name ${DOMAIN};

    location / {
        proxy_pass http://127.0.0.1:${PANEL_PORT};
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF

ln -sf /etc/nginx/sites-available/vpn-panel /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default || true
nginx -t
systemctl reload nginx

# 8. Автоматическое получение SSL-сертификата Let's Encrypt
echo "--> Автоматический выпуск SSL-сертификата через Certbot..."
CERTBOT_EMAIL_FLAG="--register-unsafely-without-email"
if [[ -n "$SSL_EMAIL" ]]; then
    CERTBOT_EMAIL_FLAG="-m ${SSL_EMAIL}"
fi

certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos ${CERTBOT_EMAIL_FLAG} --redirect || {
    echo "Предупреждение: Не удалось автоматически выпустить SSL-сертификат." >&2
    echo "Убедитесь, что A-запись домена ${DOMAIN} указывает на IP этого сервера." >&2
}

# 9. Создание systemd-сервиса панели
echo "--> Создание systemd сервиса vpn-panel.service..."
cat > /etc/systemd/system/vpn-panel.service <<EOF
[Unit]
Description=VPN Subscription Panel (FastAPI)
After=network.target

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${INSTALL_DIR}/venv/bin/python3 -m uvicorn panel.main:app --host 127.0.0.1 --port ${PANEL_PORT}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# 10. Создание systemd-сервиса бота (всегда)
echo "--> Создание systemd сервиса vpn-bot.service..."
cat > /etc/systemd/system/vpn-bot.service <<EOF
[Unit]
Description=VPN Telegram Bot (Aiogram)
After=network.target vpn-panel.service

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${INSTALL_DIR}/venv/bin/python3 -m panel.bot
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# 11. Перезапуск systemd и запуск сервисов
echo "--> Запуск сервисов панели..."
systemctl daemon-reload
systemctl enable --now vpn-panel.service
systemctl enable --now vpn-bot.service

echo "================================================================="
echo " ПОЛНОСТЬЮ АВТОМАТИЧЕСКАЯ УСТАНОВКА УСПЕШНО ЗАВЕРШЕНА!"
echo "================================================================="
echo " Публичный сайт (Маскировка): https://${DOMAIN}/"
echo " СЕКРЕТНЫЙ АДРЕС АДМИН-ПАНЕЛИ: https://${DOMAIN}/${SECRET_ADMIN_PATH}"
echo ""
echo " Логин администратора: ${ADMIN_USER}"
echo " Данные и конфигурация: ${INSTALL_DIR}/.env"
echo " SSL-сертификат: Установлен и настроен (авто-продление активна)"
echo ""
echo " Команды проверки статуса:"
echo "   systemctl status vpn-panel"
if [[ -n "$BOT_TOKEN" ]]; then
    echo "   systemctl status vpn-bot"
fi
echo "================================================================="
