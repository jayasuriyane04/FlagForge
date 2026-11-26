"""Typer + Rich command-line interface for FlagForge."""


def _force_utf8_io() -> None:
    """Make stdout/stderr UTF-8 so Rich can emit box-drawing and ✓/✗ glyphs.

    On a default Windows console (cp1252) Rich falls back to the legacy
    renderer and crashes with UnicodeEncodeError on the first non-latin-1
    glyph. Reconfiguring the streams up front — before the Rich Console in
    ``display`` is constructed — avoids that without requiring the user to
    set PYTHONIOENCODING. No-op where the streams are already UTF-8 or do
    not support reconfiguration (e.g. redirected/piped non-TTY wrappers).
    """
    import sys

    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


_force_utf8_io()

from .app import app  # noqa: E402  (import after I/O is reconfigured)

__all__ = ["app"]
