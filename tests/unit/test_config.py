"""Configuration validation tests (`docs/11` §5, `docs/18` ADR-028)."""

from __future__ import annotations

import pytest
from app.config import Config, ConfigError

SECRET = "a" * 40


def _config(**overrides: str) -> Config:
    environ = {"AIRS_SECRET_KEY": SECRET}
    environ.update(overrides)
    return Config(environ=environ)


def test_documented_defaults():
    config = _config()

    assert config.ENVIRONMENT == "development"
    assert config.MODE == "demo"
    assert config.SQLALCHEMY_DATABASE_URI == "sqlite:///airs.db"
    assert config.HOST == "127.0.0.1"
    assert config.PORT == 5000
    assert config.DRY_RUN is True
    assert config.REAL_RESPONSE_ENABLED is False
    assert config.BACKGROUND_WORKER is True
    assert config.REALTIME_ENABLED is False
    assert config.RATE_LIMIT_ENABLED is True
    assert config.MAX_CONTENT_LENGTH == 262144
    assert config.SESSION_LIFETIME_HOURS == 8
    assert config.LOG_LEVEL == "INFO"


def test_missing_secret_key_is_rejected():
    with pytest.raises(ConfigError, match="AIRS_SECRET_KEY"):
        Config(environ={})


def test_placeholder_secret_key_is_rejected():
    with pytest.raises(ConfigError, match="placeholder"):
        Config(environ={"AIRS_SECRET_KEY": "replace-with-a-long-random-secret"})


def test_short_secret_key_is_rejected():
    with pytest.raises(ConfigError, match="at least 32 characters"):
        Config(environ={"AIRS_SECRET_KEY": "tooshort"})


def test_old_nested_instance_url_is_rejected():
    with pytest.raises(ConfigError, match=r"instance/instance/airs\.db"):
        _config(AIRS_DATABASE_URL="sqlite:///instance/airs.db")


def test_non_sqlite_database_url_is_rejected():
    with pytest.raises(ConfigError, match="sqlite:///"):
        _config(AIRS_DATABASE_URL="postgresql://localhost/airs")


def test_absolute_sqlite_path_is_accepted():
    config = _config(AIRS_DATABASE_URL="sqlite:///C:/tmp/airs.db")

    assert config.SQLALCHEMY_DATABASE_URI == "sqlite:///C:/tmp/airs.db"


@pytest.mark.parametrize("port", ["not-a-port", "0", "70000"])
def test_invalid_port_is_rejected(port):
    with pytest.raises(ConfigError, match="AIRS_PORT"):
        _config(AIRS_PORT=port)


def test_unknown_mode_is_rejected():
    with pytest.raises(ConfigError, match="AIRS_MODE"):
        _config(AIRS_MODE="staging")


def test_contradictory_response_configuration_is_rejected():
    with pytest.raises(ConfigError, match="AIRS_DRY_RUN=false"):
        _config(AIRS_REAL_RESPONSE_ENABLED="true")


def test_consistent_real_response_configuration_is_accepted():
    config = _config(AIRS_DRY_RUN="false", AIRS_REAL_RESPONSE_ENABLED="true")

    assert config.DRY_RUN is False
    assert config.REAL_RESPONSE_ENABLED is True


def test_log_level_is_normalised():
    assert _config(AIRS_LOG_LEVEL="debug").LOG_LEVEL == "DEBUG"


def test_invalid_log_level_is_rejected():
    with pytest.raises(ConfigError, match="AIRS_LOG_LEVEL"):
        _config(AIRS_LOG_LEVEL="verbose")


def test_non_boolean_flag_is_rejected():
    with pytest.raises(ConfigError, match="AIRS_DRY_RUN"):
        _config(AIRS_DRY_RUN="maybe")
