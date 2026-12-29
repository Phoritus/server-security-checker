"""Make scanned text safe to show. File names and container names are untrusted."""

import re


def printable(text: str) -> str:
    """Replace control characters, including line breaks and hidden direction marks."""
    return "".join(c if c.isprintable() else "?" for c in text)


def markdown(text: str) -> str:
    """Show text exactly as written, without links, formatting or HTML."""
    text = printable(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|~#])", r"\\\1", text)
