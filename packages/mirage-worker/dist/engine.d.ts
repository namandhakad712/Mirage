import type { Catalog } from "./generated/data.js";
export declare const SPEC_VERSION = "1.1.1";
export type SignalId = "scanner_path" | "decoy_hit" | "decoy_lead_follow" | "honeytoken_use" | "path_enumeration" | "ua_suspicious" | "ua_rotation" | "no_cookie_persistence" | "headers_sparse" | "ua_missing" | "tooling_curl";
export type SignalClass = "high" | "medium";
export interface Signal {
    readonly id: SignalId;
    readonly weight: number;
    readonly class: SignalClass;
    readonly reason: string;
}
export type Verdict = "observe" | "tag" | "decoy_route" | "throttle" | "ban";
export interface Decision {
    readonly sessionKey: string;
    readonly specVersion: string;
    /** Fired signals in evaluation order (SIGNALS §4 table order). */
    readonly signals: readonly Signal[];
    readonly requestScore: number;
    /** Session cumulative score AFTER this request (SIGNALS §7). */
    readonly score: number;
    readonly verdict: Verdict;
    readonly reasonCode: string;
    readonly banTtlMs: number | null;
    /** Catalog entry to serve; set only when verdict === "decoy_route". */
    readonly decoyId: string | null;
}
/** One scored request (SIGNALS §1). Adapters pass neutral values for fields they cannot see. */
export interface Request {
    readonly method: string;
    /** Raw path including dot segments and query string. */
    readonly path: string;
    readonly clientIp: string;
    readonly userAgent: string;
    /** Count of ALL request headers, including Host and User-Agent. */
    readonly headerCount: number;
    readonly hasCookie: boolean;
    /** Optional credential material (query, Authorization header, body keys). */
    readonly authHint?: string;
    readonly tsMs: number;
    readonly allowlisted: boolean;
}
/** Tunables + data snapshots. Injected by tests; built by defaultRules() for production. */
export interface Rules {
    readonly protectedRoutes: readonly string[];
    readonly scannerPaths: readonly string[];
    readonly uaSuspicious: readonly string[];
    readonly uaVerifiedBots: readonly string[];
    readonly catalog: Catalog;
    readonly sessionTtlMs: number;
    readonly uaWindowMs: number;
    readonly enumWindowMs: number;
    readonly enumThreshold: number;
    readonly uaRotationThreshold: number;
    readonly banTtlMs: number;
}
/**
 * Honeytoken string for a (session, decoy entry, token id) triple. The engine
 * registers this exact string when it serves a decoy and later fires SIG-104
 * when it sees it in credential material. render.ts embeds the SAME formula
 * in {{TOKEN:id}} placeholders, so what the attacker reads is what the
 * engine detects.
 */
export declare function mintHoneytoken(sessionKey: string, entryId: string, tokenId: string): string;
/**
 * Strip the query string and resolve dot segments left to right (SIGNALS §3).
 * `..` at the root pops nothing: the path clamps at "/" and dot_escape is
 * flagged (scanner-style path fuzzing). Everything else — including a
 * trailing slash — is preserved verbatim, because matching against the decoy
 * and protected lists is exact on the normalized path; the one documented
 * exception (scanner-list trailing-slash insensitivity, §3.3) is applied at
 * match time in matchesScanner.
 */
export declare function normalizePath(rawPath: string): {
    path: string;
    dotEscape: boolean;
};
export declare class Engine {
    private readonly rules;
    private readonly sessions;
    private readonly scannerPaths;
    private readonly decoyByPath;
    private readonly allLeads;
    private readonly uaSuspiciousLower;
    private readonly uaVerifiedBotsLower;
    constructor(rules: Rules);
    decide(req: Request): Decision;
    private noSignalDecision;
    /** Expiry check (§7) + LRU touch + hard-cap eviction. */
    private stateFor;
    private isVerifiedBot;
    private matchesScanner;
    /**
     * Protected routes (I4, §3.3): EXACT on the normalized path — except an
     * entry ending in "/" is a directory prefix and matches everything
     * under it ("/api/" protects "/api/v1/auth", v05/v19). A non-slash
     * entry matches only itself: "/wp-login.php/extra" is NOT protected
     * (config.IsProtected semantics; pinned by v26). "/checkout2" does not
     * match "/checkout".
     */
    private isProtected;
    /** Unknown = not "/", not protected, not a scanner path, not a decoy, not a catalog lead (§4.5 + canon 4). */
    private isUnknownPath;
}
/** Policy + data defaults mirroring spec/golden-vectors/vectors.json (policy block). */
export declare function defaultRules(): Rules;
