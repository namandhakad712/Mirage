"""mirage-shield-engine — the Python port of the Mirage SIGNALS v1.1.0
decision engine.

Zero runtime dependencies beyond the standard library. The Go core, the
Cloudflare Worker (TypeScript) port and this package produce identical
results on the shared golden vectors (spec/golden-vectors/vectors.json);
parity is enforced by the test suite.

Typical use::

    from mirage_shield_engine import Engine, Request, default_rules

    engine = Engine(default_rules())
    decision = engine.decide(
        Request(
            method="GET",
            path="/.env",
            client_ip="203.0.113.7",
            user_agent="Mozilla/5.0",
            header_count=8,
            has_cookie=False,
            ts_ms=1780000000000,
        )
    )
    print(decision.verdict, decision.score, decision.reason_code)
"""

from .data import CATALOG, PROTECTED_ROUTES, RESERVED_HOSTS, SCANNER_PATHS
from .data import UA_SUSPICIOUS, UA_VERIFIED_BOTS, Catalog, CatalogEntry
from .data import CatalogHoneytoken, CatalogPersona
from .engine import SPEC_VERSION, Decision, Engine, Request, Rules, Signal
from .engine import default_rules, mint_honeytoken, normalize_path, session_key_for

__version__ = "0.3.0"

__all__ = [
    "SPEC_VERSION",
    "CATALOG",
    "PROTECTED_ROUTES",
    "RESERVED_HOSTS",
    "SCANNER_PATHS",
    "UA_SUSPICIOUS",
    "UA_VERIFIED_BOTS",
    "Catalog",
    "CatalogEntry",
    "CatalogHoneytoken",
    "CatalogPersona",
    "Decision",
    "Engine",
    "Request",
    "Rules",
    "Signal",
    "__version__",
    "default_rules",
    "mint_honeytoken",
    "normalize_path",
    "session_key_for",
]
