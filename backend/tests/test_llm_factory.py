import pytest
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq

from app.agents.llm import get_llm
from app.agents.nodes.triage import make_triage_node
from app.config import Settings


def test_agent_llm_providers_are_independently_configurable(monkeypatch):
    monkeypatch.setenv("TRIAGE_PROVIDER", "groq")
    monkeypatch.setenv("TRIAGE_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setenv("INVESTIGATOR_PROVIDER", "google")
    monkeypatch.setenv("INVESTIGATOR_MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setenv("REPORTER_PROVIDER", "groq")
    monkeypatch.setenv("REPORTER_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    monkeypatch.setenv("GOOGLE_API_KEY", "test-google-key")

    settings = Settings(_env_file=None)

    triage = get_llm("triage", settings)
    investigator = get_llm("investigator", settings)
    reporter = get_llm("reporter", settings)

    assert isinstance(triage, ChatGroq)
    assert isinstance(investigator, ChatGoogleGenerativeAI)
    assert isinstance(reporter, ChatGroq)
    assert settings.triage_llm_model == "openai/gpt-oss-120b"
    assert settings.investigator_llm_model == "gemini-3.5-flash-lite"
    assert settings.reporter_llm_model == "openai/gpt-oss-120b"
    assert triage.request_timeout == settings.llm_timeout_seconds
    assert triage.max_retries == settings.llm_max_retries
    assert reporter.max_retries == 0
    assert callable(make_triage_node(llm=triage, settings=settings))


def test_agent_llm_provider_defaults():
    settings = Settings(_env_file=None)
    assert (settings.triage_llm_provider, settings.triage_llm_model) == (
        "google",
        "gemini-3.5-flash-lite",
    )
    assert (settings.investigator_llm_provider, settings.investigator_llm_model) == (
        "google",
        "gemini-3.5-flash-lite",
    )
    assert (settings.reporter_llm_provider, settings.reporter_llm_model) == (
        "groq",
        "openai/gpt-oss-120b",
    )


def test_llm_retry_count_cannot_exceed_two():
    with pytest.raises(ValueError):
        Settings(_env_file=None, llm_max_retries=3)
