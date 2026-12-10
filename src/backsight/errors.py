"""Error types shared across Backsight."""


class BacksightError(Exception):
    """Base class for user-facing errors."""


class CompileError(BacksightError):
    """A Sigma rule could not be translated to SQL."""


class UnsupportedFeature(CompileError):
    """The rule uses a Sigma feature this compiler does not implement yet."""


class ConnectionFailed(BacksightError):
    """Could not reach ClickHouse."""
