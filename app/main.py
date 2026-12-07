"""Entry point: ``python -m app.main`` starts HTTP + UDP in one process."""

from __future__ import annotations

import logging

import uvicorn

from .api import app
from .config import settings


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    uvicorn.run(
        app,
        host=settings.http_host,
        port=settings.http_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
