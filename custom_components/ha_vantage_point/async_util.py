"""Drain work protected by a lock even if its caller is cancelled."""

import asyncio


async def finish(awaitable):
    """Do not abandon a dispatched operation when its requesting task is cancelled.

    Call inside the owning lock. The inner operation retains responsibility for its
    commit and in-memory bookkeeping. A queued caller can still be cancelled before
    acquiring the lock. Never let a second cancellation release the lock early.
    """
    task = asyncio.ensure_future(awaitable)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    result = task.result()
    if cancelled:
        raise asyncio.CancelledError
    return result
