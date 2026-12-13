"""Central factory for creating agent-specific chat models."""

from typing import Literal

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.rate_limiters import InMemoryRateLimiter

from app.config import Settings, get_settings


AgentName = Literal["triage", "investigator", "reporter"]


def get_llm(
    agent_name: AgentName,
    settings: Settings | None = None,
) -> BaseChatModel:
    settings = settings or get_settings()

    agent_config = {
        "triage": (
            settings.triage_llm_provider,
            settings.triage_llm_model,
        ),
        "investigator": (
            settings.investigator_llm_provider,
            settings.investigator_llm_model,
        ),
        "reporter": (
            settings.reporter_llm_provider,
            settings.reporter_llm_model,
        ),
    }

    if agent_name not in agent_config:
        raise ValueError(f"Unknown agent: {agent_name}")

    provider, model_name = agent_config[agent_name]
    provider = provider.strip().lower()

    api_keys = {
        "google": settings.google_api_key,
        "anthropic": settings.anthropic_api_key,
        "groq": settings.groq_api_key,
    }

    api_key = api_keys.get(provider)

    if not model_name or not model_name.strip():
        raise RuntimeError(
            f"Model name is missing for agent: {agent_name}"
        )

    if api_key is None:
        raise RuntimeError(
            f"API key is missing for provider: {provider}"
        )

    common_params = {
        "model": model_name,
        "temperature": 0,
        "timeout": settings.llm_timeout_seconds,
        "max_retries": 0 if agent_name == "reporter" else settings.llm_max_retries,
        "rate_limiter": InMemoryRateLimiter(
            requests_per_second=settings.llm_requests_per_minute / 60
        ),
    }

    if provider == "google":
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            **common_params,
            google_api_key=api_key.get_secret_value(),
        )

    elif provider == "anthropic":
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(
            **common_params,
            api_key=api_key.get_secret_value(),
        )

    elif provider == "groq":
        from langchain_groq import ChatGroq

        return ChatGroq(
            **common_params,
            api_key=api_key.get_secret_value(),
        )

    else:
        raise ValueError(
            f"Unsupported provider '{provider}' for agent '{agent_name}'"
        )