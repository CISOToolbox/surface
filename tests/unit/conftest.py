"""Unit-test bootstrap.

Built-in scanners now live as add-on modules under addons/core/ and are loaded
at import of src.scanners via the add-on loader. Point the loader at addons/core
BEFORE any test imports src.scanners so SCANNER_REGISTRY is populated, and expose
a helper to import a core add-on module directly for white-box tests.

The SQLite test databases store UUID columns as text. The models use
PostgreSQL's ``UUID`` type, which SQLAlchemy renders as a column declared
``UUID`` on SQLite. SQLite gives such a column NUMERIC affinity, so the
32-character hex it stores is turned into a number whenever it reads as one:
an id made of digits and a single ``e``, or of digits only, comes back as a
number, and loading the row fails inside ``uuid.UUID``. About one random id
in a million does it: a rare failure of whichever test drew one.
``CHAR(32)``, which SQLAlchemy uses for its generic ``Uuid`` on SQLite, has
text affinity and keeps the hex as written. PostgreSQL is not affected.
"""
import importlib.util
import os
import sys

from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.compiler import compiles


@compiles(UUID, "sqlite")
def _uuid_as_text_on_sqlite(type_, compiler, **kw):
    return "CHAR(32)"


_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.dirname(__file__))  # so tests can `from conftest import ...`
os.environ.setdefault("SURFACE_ADDON_PATHS", os.path.join(_ROOT, "addons", "core"))


def load_core_addon(name: str):
    """Import addons/{core,generic}/<name>/<name>.py as a standalone module
    (for tests that patch a scanner's subprocess/shutil or call it directly).
    Searches core first, then generic (some scanners are optional generic
    add-ons, e.g. nuclei, cve_lookup)."""
    for tier in ("core", "generic"):
        path = os.path.join(_ROOT, "addons", tier, name, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("addon_" + name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError(f"addon not found in core/ or generic/: {name}")
