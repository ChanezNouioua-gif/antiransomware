from app.config import get_settings
from app.llm import build_llm

s = get_settings()
print(f"provider={s.llm_provider} model={s.llm_model}")
print(build_llm(s).invoke("Reply with the single word: OK").content)