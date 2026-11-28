"""Helpers shared by the test modules."""

import asyncio


def run(coro):
    return asyncio.run(coro)
