"""LLM factice pour les tests du reporter : aucun appel réseau, aucune clé API.

Chaque appel consomme l'élément suivant du script (le dernier est répété) :
- une instance de ReportDraft ou un dict  -> renvoyé comme sortie structurée
- une exception (instance)                  -> levée à l'appel
- None                                      -> sortie vide
"""

from __future__ import annotations

from typing import Any


class _Structured:
    def __init__(self, parent: "FakeLLM") -> None:
        self._parent = parent

    def invoke(self, messages: Any) -> Any:
        return self._parent._next(messages)

    async def ainvoke(self, messages: Any) -> Any:
        return self._parent._next(messages)


class FakeLLM:
    def __init__(self, script: list[Any]) -> None:
        self.script = list(script)
        self.calls: list[Any] = []  # messages reçus à chaque appel

    def with_structured_output(self, schema: Any) -> _Structured:
        self.schema = schema
        return _Structured(self)

    def _next(self, messages: Any) -> Any:
        self.calls.append(messages)
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(item, BaseException):
            raise item
        return item

    @property
    def call_count(self) -> int:
        return len(self.calls)