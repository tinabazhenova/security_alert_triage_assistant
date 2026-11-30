from pathlib import Path

import pytest

from triage.config import PLACEHOLDERS, REQUIRED_VARS, ConfigError, load_settings


@pytest.fixture
def full_env(monkeypatch):
    monkeypatch.setenv("WATSONX_URL", "https://example.invalid")
    monkeypatch.setenv("WATSONX_PROJECT_ID", "test-project")
    monkeypatch.setenv("WATSONX_APIKEY", "test-key")


def test_load_settings_reads_env(full_env):
    settings = load_settings()
    assert settings.watsonx_url == "https://example.invalid"
    assert settings.watsonx_project_id == "test-project"
    assert settings.watsonx_apikey == "test-key"


@pytest.mark.parametrize("missing", REQUIRED_VARS)
def test_missing_variable_raises_clear_error(full_env, monkeypatch, missing):
    monkeypatch.delenv(missing)
    with pytest.raises(ConfigError, match=missing):
        load_settings()


@pytest.mark.parametrize(
    "name, value", [("WATSONX_PROJECT_ID", "your-project-id"), ("WATSONX_APIKEY", "your-api-key")]
)
def test_placeholder_from_env_example_is_rejected(full_env, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match=f"placeholder.*{name}"):
        load_settings()


def test_env_example_placeholders_match():
    example = (Path(__file__).resolve().parents[1] / ".env.example").read_text()
    for value in PLACEHOLDERS:
        assert f"={value}" in example


def test_blank_variable_counts_as_missing(full_env, monkeypatch):
    monkeypatch.setenv("WATSONX_APIKEY", "   ")
    with pytest.raises(ConfigError, match="WATSONX_APIKEY"):
        load_settings()
