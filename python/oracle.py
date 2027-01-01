"""Public constructor."""

from labkit.game import ProxyGame


def create_game(exercise="muo", random_bytes=None):
    """Create one fresh game: you are Alice, the original signer."""
    return ProxyGame(exercise) if random_bytes is None else ProxyGame(exercise, random_bytes)


__all__ = ["create_game"]
