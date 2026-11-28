"""What NeoZen 0.15 removes: a warning that says what to write instead."""

from __future__ import annotations

import warnings


def deprecated(what: str, instead: str, *, stacklevel: int = 3) -> None:
    """Warn, from a public function, that `what` goes in 0.15.

    The default `stacklevel` points at whoever called that function.
    """
    warnings.warn(
        f"{what} goes in NeoZen 0.15: {instead}",
        DeprecationWarning,
        stacklevel=stacklevel,
    )
