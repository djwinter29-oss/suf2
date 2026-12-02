import os
import tempfile
from pathlib import Path


def _umask() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return mask


def publish_exclusive(path: Path, data: bytes) -> None:
    """Create ``path`` with ``data`` all-or-nothing; never replace an existing file."""
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o666 & ~_umask())
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise
        except OSError:
            # Some removable or network file systems have no hard links.
            _write_exclusive(path, data)
    except OSError as error:
        _remove(temporary, error)
        raise
    _remove(temporary, None)


def _write_exclusive(path: Path, data: bytes) -> None:
    with path.open("xb") as stream:
        try:
            stream.write(data)
        except OSError as error:
            _remove(path, error)
            raise


def _remove(path: Path, cause: OSError | None) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError as cleanup_error:
        if cause is None:
            raise
        raise OSError(
            cause.errno, f"{cause.strerror or type(cause).__name__}; "
            f"cannot remove incomplete file '{path}': {cleanup_error}"
        ) from cause
