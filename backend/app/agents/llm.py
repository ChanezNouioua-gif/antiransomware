"""Fabrique du modèle de chat utilisé par les agents.

C'est le SEUL fichier qui connaît le fournisseur (LLM_PROVIDER). Les nœuds reçoivent
un BaseChatModel générique : changer de fournisseur = ajouter une branche ici.
"""

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.rate_limiters import InMemoryRateLimiter

from app.config import Settings, get_settings


def get_llm(settings: Settings | None = None) -> BaseChatModel:
    settings = settings or get_settings()
    provider = settings.llm_provider.strip().lower()

    if provider == "google":
        if settings.google_api_key is None:
            raise RuntimeError("GOOGLE_API_KEY manquante : renseigne-la dans le fichier .env")
        # Import local : la dépendance n'est requise que si ce fournisseur est choisi.
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            model=settings.llm_model,
            google_api_key=settings.google_api_key.get_secret_value(),
            # temperature=0,  # triage : on veut des réponses stables, pas créatives
            timeout=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            # Respecte LLM_REQUESTS_PER_MINUTE : les appels attendent au lieu d'échouer.
            rate_limiter=InMemoryRateLimiter(
                requests_per_second=settings.llm_requests_per_minute / 60
            ),
        )

    raise ValueError(f"LLM_PROVIDER non supporté : {settings.llm_provider!r} (attendu : google)")