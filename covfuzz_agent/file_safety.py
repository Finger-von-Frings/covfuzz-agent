"""Local file guards. No test generation, model calls or builds."""
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
import os
import stat
import tempfile

ARCHIVE = Path(__file__).resolve().parents[1] / "results"


def new_output(path: Path) -> Path:
    """Reserve a fresh directory. Never erase an existing output tree."""
    dest = path.resolve()
    if dest.is_relative_to(ARCHIVE.resolve()) or path.is_symlink():
        raise ValueError(f"Refusing archived or symlinked output: {path}")
    dest.mkdir(parents=True, exist_ok=False)
    return dest


@contextmanager
def preserve_file(path: Path):
    """Restore the pre-existing file, including original line endings, on exit."""
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError(f"Expected an existing, unlinked regular file: {path}")
    original = path.read_bytes()
    mode = stat.S_IMODE(path.stat().st_mode)
    try:
        yield
    finally:
        if path.is_symlink() or not path.is_file() or path.read_bytes() != original or stat.S_IMODE(path.stat().st_mode) != mode:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
                f.write(original)
            backup = Path(f.name)
            backup.chmod(mode)
            os.replace(backup, path)


def preserve_workspace_driver(fn):
    @wraps(fn)
    def protected(spec_path, workspace_dir, *args, **kwargs):
        with preserve_file(Path(workspace_dir) / "fuzz" / "driver.c"):
            return fn(spec_path, workspace_dir, *args, **kwargs)
    return protected
