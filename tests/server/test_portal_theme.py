"""The portal's light or dark choice: `data-theme` on <html> wins over the system setting.

These tests read portal.css, so they run without a browser. tests/e2e/test_portal_browser.py checks
the resulting colours in Chromium.
"""

from __future__ import annotations

import re
from pathlib import Path

import bpc.portal

CSS = re.sub(r"/\*.*?\*/", "", (Path(bpc.portal.__file__).parent / "static" / "portal.css").read_text(encoding="utf-8"),
             flags=re.S)


def tokens(media: str | None, selector: str) -> dict[str, str]:
    """The declarations of `selector`: at the top level, or as the only rule of the `media` block."""
    rule = re.escape(selector) + r"\s*\{([^{}]*)\}"
    pattern = rf"(?m)^{rule}" if media is None else rf"@media {re.escape(media)}\s*\{{\s*{rule}\s*\}}"
    found = re.findall(pattern, CSS)
    assert len(found) == 1, f"{len(found)} rules for {media} {selector}"
    return {k.strip(): v.strip() for k, v in (d.split(":", 1) for d in found[0].split(";") if d.strip())}


def test_the_system_setting_is_dark_unless_light_is_chosen():
    dark = tokens("screen and (prefers-color-scheme: dark)", ':root:not([data-theme="light"])')
    assert dark["color-scheme"] == "dark"
    assert CSS.count("prefers-color-scheme") == 1


def test_a_dark_choice_has_every_colour_of_the_system_dark():
    chosen = tokens("screen", ':root[data-theme="dark"]')
    assert chosen == tokens("screen and (prefers-color-scheme: dark)", ':root:not([data-theme="light"])')
    assert chosen.keys() == tokens(None, ":root").keys()


def test_print_is_light():
    """The light colours have no condition; every dark one is for the screen only."""
    assert tokens(None, ":root")["color-scheme"] == "light"
    outside_screen = re.sub(r"@media screen[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", CSS)
    assert "data-theme" not in outside_screen and "dark" not in outside_screen
