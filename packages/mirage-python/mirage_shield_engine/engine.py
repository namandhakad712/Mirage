"""Mirage decision engine — the Python port of spec/SIGNALS.md v1.1.1.

This module mirrors the Go core and the TypeScript worker semantics exactly:
the golden vectors (spec/golden-vectors/vectors.json) are the conformance gate
and any divergence is a bug in this port, never in the vectors. The engine is
deterministic, synchronous and side-effect free apart from its per-IP session
map (see the known-limits note at MAX_SESSIONS below).

Public surface: :class:`Engine`, :func:`default_rules`, :const:`SPEC_VERSION`
(plus the :class:`Request` / :class:`Decision` / :class:`Rules` /
:class:`Signal` value types). Zero runtime dependencies beyond the standard
library: the data snapshot is embedded in :mod:`mirage_shield_engine.data`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .data import CATALOG, PROTECTED_ROUTES, SCANNER_PATHS, UA_SUSPICIOUS, UA_VERIFIED_BOTS
from .data import Catalog, CatalogEntry

#: Spec version this engine implements (SIGNALS.md header).
SPEC_VERSION = "1.1.1"

SignalId = str  # one of the eleven ids in _SIGNAL_TABLE
SignalClass = str  # "high" | "medium"
Verdict = str  # "observe" | "tag" | "decoy_route" | "throttle" | "ban"


@dataclass(frozen=True)
class Signal:
    """One fired signal: a row of the fixed table (SIGNALS §4).

    The TypeScript port names the class field ``class``; Python reserves that
    word, so it is ``signal_class`` here.
    """

    id: SignalId
    weight: int
    signal_class: SignalClass
    reason: str


@dataclass(frozen=True)
class Request:
    """One scored request (SIGNALS §1).

    Adapters pass neutral values for fields they cannot see: an empty
    ``user_agent``, ``header_count`` 0 and ``auth_hint`` "" keep the
    field-dependent signals from firing.
    """

    method: str
    #: Raw path including dot segments and query string.
    path: str
    client_ip: str
    user_agent: str
    #: Count of ALL request headers, including Host and User-Agent.
    header_count: int
    has_cookie: bool
    ts_ms: int
    #: Optional credential material (query, Authorization header, body keys).
    auth_hint: str = ""
    #: Marks a never-scored client (owner, CDN, allowlisted bot) — resolved
    #: by the caller; verified-bot user agents are detected by the engine.
    allowlisted: bool = False


@dataclass(frozen=True)
class Decision:
    """The scored outcome of one request (SIGNALS §8).

    ``score`` is the session cumulative score AFTER the request (§7); the
    verdict rungs use only the request's own score and class (§5).
    """

    session_key: str
    spec_version: str
    #: Fired signals in evaluation order (SIGNALS §4 table order).
    signals: Tuple[Signal, ...]
    request_score: int
    score: int
    verdict: Verdict
    reason_code: str
    ban_ttl_ms: Optional[int]
    #: Catalog entry to serve; set only when verdict == "decoy_route".
    decoy_id: Optional[str]


@dataclass(frozen=True)
class Rules:
    """Tunables + data snapshots. Injected by tests; built by
    :func:`default_rules` for production. Treated as immutable."""

    protected_routes: Sequence[str]
    scanner_paths: Sequence[str]
    ua_suspicious: Sequence[str]
    ua_verified_bots: Sequence[str]
    catalog: Catalog
    session_ttl_ms: int = 30 * 60 * 1000
    ua_window_ms: int = 300_000
    enum_window_ms: int = 60_000
    enum_threshold: int = 8
    ua_rotation_threshold: int = 4
    ban_ttl_ms: int = 30 * 60 * 1000


# ---------------------------------------------------------------------------
# Signal table (SIGNALS §4) — fixed order, weights, classes and reason codes.
# ---------------------------------------------------------------------------

_SIGNAL_TABLE: Tuple[Signal, ...] = (
    Signal(id="scanner_path", weight=25, signal_class="high", reason="SIG-101"),
    Signal(id="decoy_hit", weight=30, signal_class="high", reason="SIG-102"),
    Signal(id="decoy_lead_follow", weight=40, signal_class="high", reason="SIG-103"),
    Signal(id="honeytoken_use", weight=50, signal_class="high", reason="SIG-104"),
    Signal(id="path_enumeration", weight=25, signal_class="high", reason="SIG-105"),
    Signal(id="ua_suspicious", weight=15, signal_class="medium", reason="SIG-106"),
    Signal(id="ua_rotation", weight=20, signal_class="medium", reason="SIG-107"),
    Signal(id="no_cookie_persistence", weight=15, signal_class="medium", reason="SIG-108"),
    Signal(id="headers_sparse", weight=10, signal_class="medium", reason="SIG-109"),
    Signal(id="ua_missing", weight=10, signal_class="medium", reason="SIG-110"),
    Signal(id="tooling_curl", weight=15, signal_class="medium", reason="SIG-111"),
)

_REASON_NONE = "SIG-000"

# Verdict-ladder thresholds (SIGNALS §5) — policy constants of the spec, not
# tunables, so they are fixed here exactly as in the reference ports.
_TAG_SCORE = 15
_TAG_CUM_BEFORE = 25
_DECOY_ROUTE_SCORE = 25
_THROTTLE_SCORE = 40
_BAN_SCORE = 60

# no_cookie_persistence request-count gate (SIGNALS §4.8): the count includes
# the current request, so the signal fires on the 5th request at the earliest.
_NO_COOKIE_REQUESTS = 5

# headers_sparse fires below this header count (SIGNALS §4.9).
_SPARSE_HEADERS_BELOW = 4


def mint_honeytoken(session_key: str, entry_id: str, token_id: str) -> str:
    """Honeytoken string for a (session, decoy entry, token id) triple.

    The engine registers this exact string when it serves a decoy and later
    fires SIG-104 when it sees it in credential material. The decoy renderer
    embeds the SAME formula in ``{{TOKEN:id}}`` placeholders, so what the
    attacker reads is what the engine detects.
    """
    digest = hashlib.sha256(f"{session_key}:{entry_id}:{token_id}".encode("utf-8"))
    return "mrg_live_" + digest.hexdigest()[:24]


def session_key_for(client_ip: str) -> str:
    """Session key: first 32 hex characters of sha256(client_ip) (SIGNALS §2)."""
    return hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Path handling (SIGNALS §3)
# ---------------------------------------------------------------------------


def _strip_trailing_slash(p: str) -> str:
    return p[:-1] if len(p) > 1 and p.endswith("/") else p


def normalize_path(raw_path: str) -> Tuple[str, bool]:
    """Strip the query string and resolve dot segments left to right
    (SIGNALS §3). ``..`` at the root pops nothing: the path clamps at "/" and
    dot_escape is flagged (scanner-style path fuzzing). Everything else —
    including a trailing slash — is preserved verbatim, because matching
    against the decoy and protected lists is exact on the normalized path; the
    one documented exception (scanner-list trailing-slash insensitivity,
    §3.3) is applied at match time in :meth:`Engine._matches_scanner`.

    Returns ``(normalized_path, dot_escape)``.
    """
    p = raw_path
    q = p.find("?")
    if q != -1:
        p = p[:q]
    if not p.startswith("/"):  # defensive: paths are expected absolute
        p = "/" + p

    segments = p.split("/")  # "" head, then one per segment ("" tail if trailing slash)
    out: List[str] = []
    dot_escape = False
    for seg in segments[1:]:
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if not out:
                dot_escape = True  # clamped at the root
            else:
                out.pop()
            continue
        out.append(seg)
    normalized = "/" + "/".join(out)
    if out and p.endswith("/"):
        normalized += "/"
    return normalized, dot_escape


# ---------------------------------------------------------------------------
# Session state (SIGNALS §7)
# ---------------------------------------------------------------------------


@dataclass
class _SessionState:
    """Mutable per-session state (SIGNALS §7). first_ts is derivable from
    last_ts of the first request and no decision reads it, so it is not
    stored — same as the Go core."""

    last_ts: int = 0
    request_count: int = 0
    cumulative_score: int = 0
    cookie_ever: bool = False
    ua_seen: List[Tuple[str, int]] = field(default_factory=list)
    unknown_paths: List[Tuple[str, int]] = field(default_factory=list)
    decoys_served: List[str] = field(default_factory=list)
    leads_known: Set[str] = field(default_factory=set)
    tokens_minted: List[str] = field(default_factory=list)


def _prune_window(entries: List[Tuple[str, int]], ts_ms: int, window_ms: int) -> None:
    """Keep only entries inside the trailing window relative to ``ts_ms``
    (inclusive, SIGNALS §7). Entries are appended in request order, so the
    oldest is always at the front."""
    while entries and ts_ms - entries[0][1] > window_ms:
        entries.pop(0)


def _reason_code_of(signals: Sequence[Signal]) -> str:
    """reason_code = highest-weight signal; ties resolve to the earliest in
    evaluation order (canon 3)."""
    if not signals:
        return _REASON_NONE
    best = 0
    for i in range(1, len(signals)):
        if signals[i].weight > signals[best].weight:
            best = i
    return signals[best].reason


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

#: Hard cap on tracked sessions. KNOWN LIMIT: this map is process-local — a
#: long-lived Python process may be recycled at any time, so session state
#: here is best-effort and always a subset of what the Go core sees. Durable
#: enforcement belongs to the core; an embedded port only needs enough memory
#: to catch in-flight scanning sessions. Oldest-last-seen sessions are
#: evicted first: dict insertion order doubles as the LRU order because every
#: request re-inserts its key.
_MAX_SESSIONS = 50_000


class Engine:
    """The deterministic Mirage decision engine (SIGNALS v1.1.1).

    Build one engine, feed requests to :meth:`decide` in order; per-IP
    session state accumulates inside. Not thread-safe (the Go core guards the
    same map with a mutex; wrap with a lock if you share an instance across
    threads).
    """

    def __init__(self, rules: Rules) -> None:
        self._rules = rules
        self._sessions: Dict[str, _SessionState] = {}
        # Precomputed lookups (Rules is treated as immutable).
        # Trailing-slash-insensitive compare (SIGNALS §3.3): both sides are
        # matched with the trailing slash stripped, so the list entry
        # "/phpmyadmin-old/" matches the request path "/phpmyadmin-old" and
        # vice versa. List entries are otherwise kept exactly as in the data.
        self._scanner_paths: Set[str] = {_strip_trailing_slash(p) for p in rules.scanner_paths}
        self._decoy_by_path: Dict[str, CatalogEntry] = {e.path: e for e in rules.catalog.entries}
        # Canon decision 4: unknown-path counting excludes ALL catalog lead
        # paths, not only the ones already served — a lead is Mirage territory.
        self._all_leads: Set[str] = {lead for e in rules.catalog.entries for lead in e.leads}
        self._ua_suspicious_lower: List[str] = [s.lower() for s in rules.ua_suspicious]
        self._ua_verified_bots_lower: List[str] = [s.lower() for s in rules.ua_verified_bots]

    def decide(self, req: Request) -> Decision:
        """Score one request and return the decision (SIGNALS §3–§8)."""
        # Session key: first 32 hex chars of sha256(client_ip) (SIGNALS §2).
        session_key = session_key_for(req.client_ip)

        # Never-scored identities (SIGNALS §2): allowlisted addresses and
        # verified-bot user agents produce observe with NO session state, so a
        # bot never meets a trap (I12) and an owner IP never accrues score.
        if req.allowlisted or self._is_verified_bot(req.user_agent):
            return self._no_signal_decision(session_key)

        norm_path, dot_escape = normalize_path(req.path)
        state = self._state_for(session_key, req.ts_ms)
        cum_before = state.cumulative_score

        # --- session bookkeeping, then window pruning (SIGNALS §7: windows
        #     keep only entries inside their trailing window, pruned after
        #     EVERY request — not only when this request contributes; a
        #     stale entry otherwise becomes a phantom ua_rotation or
        #     path_enumeration hundreds of seconds later, pinned by
        #     v24/v25). The cookie flag is recorded after signal
        #     evaluation (§6.3 canon: a cookie on the current request does
        #     not gate no_cookie_persistence — pinned by v27). ---
        state.request_count += 1
        if req.user_agent != "":
            state.ua_seen.append((req.user_agent, req.ts_ms))
        _prune_window(state.ua_seen, req.ts_ms, self._rules.ua_window_ms)
        if self._is_unknown_path(norm_path):
            state.unknown_paths.append((norm_path, req.ts_ms))
        _prune_window(state.unknown_paths, req.ts_ms, self._rules.enum_window_ms)

        # --- signals, in table order 1→11 (SIGNALS §4). A later signal may
        #     read, but never change, the outcome of an earlier one. ---
        fired = [False] * len(_SIGNAL_TABLE)

        # 1. scanner_path: list match OR dot_escape (SIG-101).
        fired[0] = self._matches_scanner(norm_path) or dot_escape

        # 2. decoy_hit, suppressed when scanner_path fired (SIG-102, §4.2): a
        #    scanner-list hit already fully explains the request.
        decoy_entry = self._decoy_by_path.get(norm_path)
        fired[1] = decoy_entry is not None and not fired[0]

        # 3. decoy_lead_follow (SIG-103): a path that exists only inside a
        #    decoy served earlier to this session.
        fired[2] = norm_path in state.leads_known

        # 4. honeytoken_use (SIG-104): a token minted for this session
        #    appears in the credential material visible to the adapter.
        auth_hint = req.auth_hint
        fired[3] = auth_hint != "" and any(t in auth_hint for t in state.tokens_minted)

        # 5. path_enumeration (SIG-105): >= 8 distinct unknown paths in the
        #    trailing 60 s window. The window already includes this request's
        #    path (recorded above), matching the hand-computed derivations.
        fired[4] = len({path for path, _ in state.unknown_paths}) >= self._rules.enum_threshold

        # Ungating set for tooling_curl and ua_rotation: the five high
        # signals (canon decision 1). Medium signals never ungate, and prior
        # session score never ungates (§6.1).
        ungated = fired[0] or fired[1] or fired[2] or fired[3] or fired[4]

        # 6. ua_suspicious (SIG-106): case-insensitive substring match.
        ua_lower = req.user_agent.lower()
        fired[5] = any(s != "" and s in ua_lower for s in self._ua_suspicious_lower)

        # 7. ua_rotation (SIG-107): >= 4 distinct non-empty UAs in the
        #    trailing 300 s AND a same-request high signal (gated, §6.2). A
        #    session that merely rotates UAs is never scored on rotation alone.
        distinct_uas = len({ua for ua, _ in state.ua_seen})
        fired[6] = distinct_uas >= self._rules.ua_rotation_threshold and ungated

        # 8. no_cookie_persistence (SIG-108, gated §6.3): fires only in an
        #    otherwise-clean session — request count >= 5 including this
        #    request (canon 5), never a cookie in the session's history
        #    BEFORE this request (canon: this request's own cookie does
        #    not gate it, pinned by v27), cumulative score 0 before this
        #    request, and none of signals 1-7 fired (canon 2).
        #    headers_sparse / ua_missing / tooling_curl may co-fire.
        predecessors_fired = (
            fired[0] or fired[1] or fired[2] or fired[3] or fired[4] or fired[5] or fired[6]
        )
        fired[7] = (
            state.request_count >= _NO_COOKIE_REQUESTS
            and not state.cookie_ever
            and cum_before == 0
            and not predecessors_fired
        )

        # 9. headers_sparse (SIG-109): fires on every sparse request.
        fired[8] = req.header_count < _SPARSE_HEADERS_BELOW

        # 10. ua_missing (SIG-110): header absent or empty string.
        fired[9] = req.user_agent == ""

        # 11. tooling_curl (SIG-111, gated §6.1): curl/ UA plus an earlier
        #     same-request high signal; headers_sparse does NOT ungate.
        fired[10] = "curl/" in ua_lower and ungated

        signals = tuple(sig for i, sig in enumerate(_SIGNAL_TABLE) if fired[i])
        request_score = sum(s.weight for s in signals)
        request_class_high = any(s.signal_class == "high" for s in signals)
        path_protected = self._is_protected(norm_path)

        # --- verdict ladder (SIGNALS §5): the highest rung whose condition
        #     holds wins. Rungs 2-4 use only the request's own score and
        #     class; history alone can tag (rung 1) but never escalates (§7). ---
        verdict: Verdict = "observe"
        if request_score >= _TAG_SCORE or cum_before >= _TAG_CUM_BEFORE:
            verdict = "tag"
        if (
            request_score >= _DECOY_ROUTE_SCORE
            and request_class_high
            and decoy_entry is not None
            and not path_protected
        ):
            verdict = "decoy_route"
        if request_score >= _THROTTLE_SCORE:
            verdict = "throttle"
        honeytoken_fired = fired[3]
        if honeytoken_fired or (fired[2] and not path_protected) or (
            request_score >= _BAN_SCORE and request_class_high
        ):
            verdict = "ban"
        # Protected-route cap (I4): at most tag, except honeytoken_use which
        # survives the cap and produces ban (R3 exception: a leaked fake
        # credential in use is near-certain evidence regardless of route).
        if path_protected and verdict != "observe":
            verdict = "ban" if honeytoken_fired else "tag"

        # --- record ---
        state.cumulative_score += request_score
        if req.has_cookie:
            state.cookie_ever = True
        # Canon decision 6: decoy serving (lead registration + honeytoken
        # minting) happens only on decoy_route; throttle and ban do not serve.
        if verdict == "decoy_route" and decoy_entry is not None:
            state.decoys_served.append(decoy_entry.id)
            for lead in decoy_entry.leads:
                state.leads_known.add(lead)
            for token in decoy_entry.honeytokens:
                state.tokens_minted.append(mint_honeytoken(session_key, decoy_entry.id, token.id))

        return Decision(
            session_key=session_key,
            spec_version=SPEC_VERSION,
            signals=signals,
            request_score=request_score,
            score=state.cumulative_score,
            verdict=verdict,
            reason_code=_reason_code_of(signals),
            ban_ttl_ms=self._rules.ban_ttl_ms if verdict == "ban" else None,
            decoy_id=decoy_entry.id if verdict == "decoy_route" and decoy_entry is not None else None,
        )

    def _no_signal_decision(self, session_key: str) -> Decision:
        return Decision(
            session_key=session_key,
            spec_version=SPEC_VERSION,
            signals=(),
            request_score=0,
            score=0,
            verdict="observe",
            reason_code=_REASON_NONE,
            ban_ttl_ms=None,
            decoy_id=None,
        )

    def _state_for(self, session_key: str, ts_ms: int) -> _SessionState:
        """Expiry check (§7) + LRU touch + hard-cap eviction."""
        state = self._sessions.get(session_key)
        if state is not None and ts_ms - state.last_ts > self._rules.session_ttl_ms:
            del self._sessions[session_key]  # expired: a new session epoch begins
            state = None
        if state is None:
            state = _SessionState()
        state.last_ts = ts_ms
        # LRU touch: re-insert so dict order mirrors last-seen recency.
        self._sessions.pop(session_key, None)
        self._sessions[session_key] = state
        while len(self._sessions) > _MAX_SESSIONS:
            oldest = next(iter(self._sessions))
            del self._sessions[oldest]
        return state

    def _is_verified_bot(self, user_agent: str) -> bool:
        ua = user_agent.lower()
        return any(s != "" and s in ua for s in self._ua_verified_bots_lower)

    def _matches_scanner(self, norm_path: str) -> bool:
        return _strip_trailing_slash(norm_path) in self._scanner_paths

    def _is_protected(self, norm_path: str) -> bool:
        """Protected routes (I4, §3.3): EXACT on the normalized path —
        except an entry ending in "/" is a directory prefix and matches
        everything under it ("/api/" protects "/api/v1/auth", v05/v19).
        A non-slash entry matches only itself: "/wp-login.php/extra" is
        NOT protected (config.IsProtected semantics; pinned by v26).
        "/checkout2" does not match "/checkout"."""
        for route in self._rules.protected_routes:
            if norm_path == route:
                return True
            if route.endswith("/") and norm_path.startswith(route):
                return True
        return False

    def _is_unknown_path(self, norm_path: str) -> bool:
        """Unknown = not "/", not protected, not a scanner path, not a decoy,
        not a catalog lead (§4.5 + canon 4)."""
        return (
            norm_path != "/"
            and not self._is_protected(norm_path)
            and not self._matches_scanner(norm_path)
            and norm_path not in self._decoy_by_path
            and norm_path not in self._all_leads
        )


def default_rules() -> Rules:
    """Policy + data defaults mirroring spec/golden-vectors/vectors.json
    (policy block) and the compiled data snapshot in
    packages/mirage-worker/src/generated/data.ts."""
    return Rules(
        protected_routes=PROTECTED_ROUTES,
        scanner_paths=SCANNER_PATHS,
        ua_suspicious=UA_SUSPICIOUS,
        ua_verified_bots=UA_VERIFIED_BOTS,
        catalog=CATALOG,
        session_ttl_ms=30 * 60 * 1000,
        ua_window_ms=300_000,
        enum_window_ms=60_000,
        enum_threshold=8,
        ua_rotation_threshold=4,
        ban_ttl_ms=30 * 60 * 1000,
    )
