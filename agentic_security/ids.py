"""The one ID scheme: Stripe-style IDs, such as ``run_4fK9...``.

A short prefix says what the ID names, and random base62 makes it unique.
"""

import secrets
import string

BASE62 = string.digits + string.ascii_letters


def new_id(prefix: str, length: int = 24) -> str:
    """A Stripe-style ID, such as run_4fK9..."""
    return f"{prefix}_{''.join(secrets.choice(BASE62) for _ in range(length))}"
