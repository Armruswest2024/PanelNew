import os
from pathlib import Path

from .app import create_app


app = create_app(
    Path(os.getenv("DATABASE_PATH", "./data/panel.db")),
    os.getenv("ADMIN_USERNAME", "adm_manager"),
    os.getenv("ADMIN_PASSWORD_HASH", ""),
    os.getenv("SECRET_ADMIN_PATH", "admin"),
)
