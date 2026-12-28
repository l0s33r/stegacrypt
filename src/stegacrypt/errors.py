"""Public error types, separated from library implementation details."""


class StegacryptError(Exception):
    """An expected failure in the local encryption workflow."""


class FormatError(StegacryptError):
    """The carrier or envelope is not supported or is malformed."""


class CapacityError(StegacryptError):
    """The requested operation exceeds a documented resource bound."""


class KeyFileError(StegacryptError):
    """A key is unreadable, invalid, or not supported."""


class DecryptionError(StegacryptError):
    """The recipient could not authenticate and decrypt the envelope."""


class OutputError(StegacryptError):
    """An output could not be written safely."""
