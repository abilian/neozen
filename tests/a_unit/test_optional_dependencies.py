"""asyncpg, ldap3, bcrypt and phonenumbers are extras: no module may need them unasked."""

from __future__ import annotations

import subprocess  # ruff: ignore[suspicious-subprocess-import]
import sys
import textwrap

import pytest


@pytest.mark.parametrize("blocked", ["asyncpg", "ldap3", "bcrypt"])
def test_every_module_imports_without(blocked: str) -> None:
    code = textwrap.dedent(
        f"""
        import importlib, pkgutil, sys
        sys.modules[{blocked!r}] = None  # any import of it raises ImportError
        import neozen
        failed = []
        for mod in pkgutil.walk_packages(neozen.__path__, "neozen."):
            try:
                importlib.import_module(mod.name)
            except ImportError as e:
                if {blocked!r} in str(e):
                    failed.append(mod.name)
        print(",".join(failed))
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == ""


def test_core_dependencies_exclude_extras() -> None:
    from importlib.metadata import requires

    core = [r for r in requires("neozen") or [] if "extra ==" not in r]
    assert not [r for r in core if r.startswith(("asyncpg", "ldap3"))]


#: What an embedding host imports (the OAuth / OIDC provider, the password
#: factor), none of which may need the `phone` extra.
_WITHOUT_PHONE = (
    "neozen.core.identifiers",
    "neozen.core.factors.password",
    "neozen.core.oauth",
    "neozen.core.oidc",
    "neozen.storage.sqlalchemy.oauth_models",
)


def test_provider_imports_without_phonenumbers() -> None:
    code = textwrap.dedent(
        f"""
        import importlib, sys
        sys.modules["phonenumbers"] = None
        for name in {_WITHOUT_PHONE!r}:
            importlib.import_module(name)
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


def test_phone_identifier_is_still_exported() -> None:
    from neozen.core.identifiers import PhoneIdentifier, phone

    assert PhoneIdentifier is phone.PhoneIdentifier
