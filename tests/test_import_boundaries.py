"""The library must not depend on an HTTP framework, and its core must not depend on SQLAlchemy.

Modules are imported in a fresh interpreter, since the test process may already have the
forbidden packages loaded.
"""

import pkgutil
import subprocess
import sys

import sessionwarden

SQLALCHEMY_SUBPACKAGE = "sessionwarden.sqlalchemy"
HTTP_PACKAGES = ["fastapi", "starlette"]
CORE_FORBIDDEN_PACKAGES = [*HTTP_PACKAGES, "sqlalchemy"]
KNOWN_CORE_MODULE = "sessionwarden.errors"
STANDARD_LIBRARY_MODULE = "json"


def find_library_modules() -> list[str]:
    return [
        module.name
        for module in pkgutil.walk_packages(sessionwarden.__path__, f"{sessionwarden.__name__}.")
    ]


def find_core_modules() -> list[str]:
    return [
        name
        for name in find_library_modules()
        if name != SQLALCHEMY_SUBPACKAGE and not name.startswith(f"{SQLALCHEMY_SUBPACKAGE}.")
    ]


def find_loaded_packages(modules: list[str], packages: list[str]) -> list[str]:
    script = (
        "import importlib, sys\n"
        f"for name in {modules!r}:\n"
        "    importlib.import_module(name)\n"
        f"print(','.join(package for package in {packages!r} if package in sys.modules))\n"
    )
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)

    assert result.returncode == 0, result.stderr
    output = result.stdout.strip()

    return output.split(",") if output else []


class TestFindLoadedPackages:
    def test_find_loaded_packages_core_modules_returns_empty_list(self):
        assert find_loaded_packages(find_core_modules(), CORE_FORBIDDEN_PACKAGES) == []

    def test_find_loaded_packages_library_modules_returns_empty_list(self):
        assert find_loaded_packages(find_library_modules(), HTTP_PACKAGES) == []

    def test_find_loaded_packages_imported_package_returns_it(self):
        loaded = find_loaded_packages([STANDARD_LIBRARY_MODULE], [STANDARD_LIBRARY_MODULE])

        assert loaded == [STANDARD_LIBRARY_MODULE]


class TestFindCoreModules:
    def test_find_core_modules_returns_known_core_module(self):
        assert KNOWN_CORE_MODULE in find_core_modules()
