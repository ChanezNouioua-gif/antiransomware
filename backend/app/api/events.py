"""In-process fan-out of persisted incident changes to SSE clients."""

import asyncio
import logging

from app.schemas import IncidentSummary

log = logging.getLogger(__name__)


class IncidentEventBroker:
    def __init__(self, queue_size: int = 100):
        self._queue_size = queue_size
        self._subscribers: set[asyncio.Queue[IncidentSummary]] = set()

    def subscribe(self) -> asyncio.Queue[IncidentSummary]:
        queue: asyncio.Queue[IncidentSummary] = asyncio.Queue(self._queue_size)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[IncidentSummary]) -> None:
        self._subscribers.discard(queue)

    def publish(self, summary: IncidentSummary) -> None:
        for queue in tuple(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                log.warning("Dropping an older SSE update for a slow client.")
            queue.put_nowait(summary)
