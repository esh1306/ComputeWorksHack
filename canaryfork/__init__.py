"""CanaryFork: trap the leak, rewind, and heal. Deterministic security runtime for AI agents."""

__version__ = "0.1.0"


def protect(*args, **kwargs):
    from .sdk import protect as _protect

    return _protect(*args, **kwargs)


__all__ = ["protect", "__version__"]
