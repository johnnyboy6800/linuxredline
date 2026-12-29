"""Domain exceptions for cooperative cancellation."""


class OperationCancelled(Exception):
    """Raised when a long-running operation is explicitly cancelled by the user."""

    pass