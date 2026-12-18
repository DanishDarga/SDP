import pytest

from app.core.config import Settings


def test_settings_load_explicit_env_file(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "GEMINI_API_KEY=test-gemini-key\nGEMINI_MODEL_NAME=test-model\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SIEM_ENV_FILE", str(env_file))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL_NAME", raising=False)

    settings = Settings()

    assert settings.GEMINI_API_KEY == "test-gemini-key"
    assert settings.GEMINI_MODEL_NAME == "test-model"


def test_settings_reject_missing_explicit_env_file(monkeypatch, tmp_path):
    monkeypatch.setenv("SIEM_ENV_FILE", str(tmp_path / "missing.env"))

    with pytest.raises(FileNotFoundError, match="SIEM_ENV_FILE does not exist"):
        Settings()


def test_settings_default_to_supported_gemini_model(monkeypatch, tmp_path):
    env_file = tmp_path / "empty.env"
    env_file.write_text("", encoding="utf-8")
    monkeypatch.setenv("SIEM_ENV_FILE", str(env_file))
    monkeypatch.delenv("GEMINI_MODEL_NAME", raising=False)

    assert Settings().GEMINI_MODEL_NAME == "gemini-3.5-flash-lite"
