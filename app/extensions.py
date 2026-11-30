"""Flask extension objects and the ORM base class.

Extensions are instantiated unbound here and attached to the application in
the factory, so tests can build isolated applications.
"""

from __future__ import annotations

import sqlite3

from flask_limiter import Limiter
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase

from app.core.security import rate_limit_key


class Base(DeclarativeBase):
    """Declarative base shared by every ORM model."""


db = SQLAlchemy(model_class=Base)
migrate = Migrate()
csrf = CSRFProtect()
# Keyed by session user when signed in, by client address otherwise (`docs/06` §1.7).
limiter = Limiter(key_func=rate_limit_key, storage_uri="memory://")


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection: object, _record: object) -> None:
    """Enable ``PRAGMA foreign_keys=ON`` on every SQLite connection.

    Required by `docs/05` §3: SQLite defaults to foreign keys being disabled.
    """
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()
