"""In-process fan-out of persisted incident changes to SSE clients."""

import asyncio
import logging

from app.schemas import IncidentSummary

log = logging.getLogger(__name__)


class IncidentEventBroker:
    def __init__(self, queue_size: int = 100):
        self._queue_size = queue_size
        self._subscribers: dict[asyncio.Queue[IncidentSummary], str | None] = {}

    def subscribe(self, tenant_id: str | None = None) -> asyncio.Queue[IncidentSummary]:
        queue: asyncio.Queue[IncidentSummary] = asyncio.Queue(self._queue_size)
        self._subscribers[queue] = tenant_id
        return queue

    def unsubscribe(self, queue: asyncio.Queue[IncidentSummary]) -> None:
        self._subscribers.pop(queue, None)

    def publish(self, summary: IncidentSummary, tenant_id: str | None = None) -> None:
        for queue, subscriber_tenant in tuple(self._subscribers.items()):
            if subscriber_tenant != tenant_id:
                continue
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                log.warning("Dropping an older SSE update for a slow client.")
            queue.put_nowait(summary)
