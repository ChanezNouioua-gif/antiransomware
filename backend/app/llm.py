from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.rate_limiters import InMemoryRateLimiter

from app.config import Settings, get_settings


def build_llm(settings: Settings | None = None) -> BaseChatModel:
    s = settings or get_settings()
    limiter = InMemoryRateLimiter(requests_per_second=s.llm_requests_per_minute / 60)

    if s.llm_provider == "groq":
        if s.groq_api_key is None:
            raise RuntimeError("GROQ_API_KEY is not set (see .env)")
        from langchain_groq import ChatGroq

        return ChatGroq(
            model=s.llm_model,
            api_key=s.groq_api_key,
            temperature=s.llm_temperature,
            max_retries=s.llm_max_retries,
            timeout=s.llm_timeout_seconds,
            rate_limiter=limiter,
        )

    if s.llm_provider == "grok":
        if s.xai_api_key is None:
            raise RuntimeError("XAI_API_KEY is not set (see .env)")
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(
            model=s.llm_model,
            api_key=s.xai_api_key.get_secret_value(),
            base_url="https://api.x.ai/v1",
            temperature=s.llm_temperature,
            max_retries=s.llm_max_retries,
            timeout=s.llm_timeout_seconds,
            rate_limiter=limiter,
        )

    if s.anthropic_api_key is None:
        raise RuntimeError("ANTHROPIC_API_KEY is not set (see .env)")
    from langchain_anthropic import ChatAnthropic

    return ChatAnthropic(
        model=s.llm_model,
        api_key=s.anthropic_api_key,
        temperature=s.llm_temperature,
        max_retries=s.llm_max_retries,
        timeout=s.llm_timeout_seconds,
        rate_limiter=limiter,
    )