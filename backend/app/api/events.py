"""In-process fan-out of persisted incident changes to SSE clients."""

import asyncio
import logging

from app.schemas import IncidentSummary

log = logging.getLogger(__name__)


class IncidentEventBroker:
    def __init__(self, queue_size: int = 100):
        self._queue_size = queue_size
        self._subscribers: dict[str, set[asyncio.Queue[IncidentSummary]]] = {}

    def subscribe(self, tenant_id: str = "unassigned") -> asyncio.Queue[IncidentSummary]:
        queue: asyncio.Queue[IncidentSummary] = asyncio.Queue(self._queue_size)
        self._subscribers.setdefault(tenant_id, set()).add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[IncidentSummary], tenant_id: str = "unassigned") -> None:
        queues = self._subscribers.get(tenant_id)
        if queues:
            queues.discard(queue)

    def publish(self, summary: IncidentSummary) -> None:
        tenant_id = summary.tenant_id or "unassigned"
        for queue in tuple(self._subscribers.get(tenant_id, set())):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                log.warning("Dropping an older SSE update for a slow client.")
            queue.put_nowait(summary)
