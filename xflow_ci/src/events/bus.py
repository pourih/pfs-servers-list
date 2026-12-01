"""Thread-safe and async-compatible publish-subscribe EventBus."""
from __future__ import annotations

import asyncio
import inspect
import logging
import threading
from typing import Any, Callable, Type

logger = logging.getLogger(__name__)


class EventBus:
    """Publish-subscribe event bus supporting both synchronous and coroutine handlers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._subscribers: dict[Type[Any], list[Callable[[Any], Any]]] = {}
        self._global_subscribers: list[Callable[[Any], Any]] = []

    def subscribe(self, event_type: Type[Any], handler: Callable[[Any], Any]) -> None:
        """Subscribe a callback to a specific event type."""
        with self._lock:
            if event_type not in self._subscribers:
                self._subscribers[event_type] = []
            if handler not in self._subscribers[event_type]:
                self._subscribers[event_type].append(handler)

    def subscribe_all(self, handler: Callable[[Any], Any]) -> None:
        """Subscribe a callback to all published events."""
        with self._lock:
            if handler not in self._global_subscribers:
                self._global_subscribers.append(handler)

    def unsubscribe(self, handler: Callable[[Any], Any], event_type: Type[Any] | None = None) -> None:
        """Unsubscribe a handler from a specific event type or globally."""
        with self._lock:
            if event_type is not None:
                if event_type in self._subscribers and handler in self._subscribers[event_type]:
                    self._subscribers[event_type].remove(handler)
            else:
                for handlers in self._subscribers.values():
                    if handler in handlers:
                        handlers.remove(handler)
                if handler in self._global_subscribers:
                    self._global_subscribers.remove(handler)

    def publish(self, event: Any) -> None:
        """Publish an event to all subscribed handlers synchronously or schedule onto the loop."""
        handlers = self._get_matching_handlers(type(event))

        for handler in handlers:
            try:
                if inspect.iscoroutinefunction(handler):
                    try:
                        loop = asyncio.get_running_loop()
                        loop.create_task(handler(event))
                    except RuntimeError:
                        asyncio.run(handler(event))
                else:
                    handler(event)
            except Exception as err:
                logger.error("Error executing event handler %s: %s", handler, err, exc_info=True)

    async def publish_async(self, event: Any) -> None:
        """Publish an event and await any asynchronous coroutine handlers."""
        handlers = self._get_matching_handlers(type(event))

        for handler in handlers:
            try:
                if inspect.iscoroutinefunction(handler):
                    await handler(event)
                else:
                    handler(event)
            except Exception as err:
                logger.error("Error executing async event handler %s: %s", handler, err, exc_info=True)

    def _get_matching_handlers(self, event_cls: Type[Any]) -> list[Callable[[Any], Any]]:
        """Retrieve all handlers registered for this event class or any parent classes."""
        with self._lock:
            matched: list[Callable[[Any], Any]] = []
            for registered_cls, handlers in self._subscribers.items():
                if issubclass(event_cls, registered_cls):
                    matched.extend(handlers)
            matched.extend(self._global_subscribers)
            return matched
