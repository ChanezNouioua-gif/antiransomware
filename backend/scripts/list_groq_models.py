"""Liste les modèles Groq visibles avec ta clé, puis teste lesquels répondent
(texte simple + sortie structurée, nécessaire au reporter). N'affiche jamais la clé.

Usage : py -3.12 -m scripts.list_groq_models
"""

import time

from groq import Groq
from langchain_groq import ChatGroq
from pydantic import BaseModel

from app.config import get_settings


class Ping(BaseModel):
    word: str


SKIP = ("whisper", "tts", "guard", "playai", "embed", "orpheus", "safeguard")
MAX_TESTED = 15

settings = get_settings()
if settings.groq_api_key is None:
    raise SystemExit("GROQ_API_KEY is not set in .env")
key = settings.groq_api_key.get_secret_value()

ids = sorted(m.id for m in Groq(api_key=key).models.list().data)
print(f"{len(ids)} models visible to this key")
chat_models = [i for i in ids if not any(s in i.lower() for s in SKIP)]
print("Chat candidates:", ", ".join(chat_models), "\n")

for name in chat_models[:MAX_TESTED]:
    try:
        llm = ChatGroq(model=name, api_key=key, temperature=0, max_retries=0, timeout=30)
        text = llm.invoke("Reply with the single word: OK").content
    except Exception as exc:  # noqa: BLE001
        print(f"FAILS      {name}: {str(exc).splitlines()[0][:100]}")
        time.sleep(2)
        continue
    try:
        out = llm.with_structured_output(Ping).invoke("Set word to hello.")
        structured = "yes" if isinstance(out, Ping) else "no"
        print(f"WORKS      {name}: text={str(text)[:20]!r} structured={structured}")
    except Exception as exc:  # noqa: BLE001
        print(f"TEXT-ONLY  {name}: structured output failed: {str(exc).splitlines()[0][:80]}")
    time.sleep(2)
