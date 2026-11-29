import type { Decision, Request as MirageRequest, Verdict } from "./engine.js";
export interface Env {
    /**
     * v1: no bindings required. MIRAGE_TOKENS is reserved for a future
     * honeytoken-registry binding; absent or present, it changes nothing in
     * the decision path today.
     */
    MIRAGE_TOKENS?: string;
}
export declare const PROTOCOL_VERSION = "1";
export type ProtocolAction = "pass" | "serve_decoy" | "throttle" | "ban";
export interface ProtocolDecision {
    readonly protocolVersion: string;
    readonly specVersion?: string;
    readonly verdict: Verdict;
    readonly action: ProtocolAction;
    readonly decoyId: string | null;
    readonly sessionKey: string | null;
    readonly reasonCode: string;
    readonly requestScore: number;
    readonly score: number;
    readonly signals: readonly string[];
    readonly banTtlMs: number | null;
}
export interface AdapterEvent {
    readonly protocolVersion: string;
    readonly tsMs: number;
    readonly sessionKey: string | null;
    readonly clientIp: string;
    readonly method: string;
    readonly path: string;
    readonly decision: ProtocolDecision;
}
export interface EventStats {
    readonly capacity: number;
    readonly size: number;
    readonly dropped: number;
    readonly failOpen: number;
}
/**
 * Extract the raw path (dot segments + query) from an absolute URL without
 * URL-path normalization: WHATWG URL parsing resolves ".." segments, which
 * would erase exactly the evidence dot_escape (SIGNALS §3.2) must see.
 * Exported so tests can pin the no-normalization property — note that some
 * runtimes (e.g. Node's undici) already normalize inside the Request
 * constructor; this function guarantees the Worker never adds more.
 */
export declare function rawPathFromUrl(url: string): string;
export interface HandlerDeps {
    /** Decision function; defaults to a fresh Engine over defaultRules(). */
    decide?: (req: MirageRequest) => Decision;
    /** Injectable clock for tests. */
    now?: () => number;
    /** Injectable origin fetch for tests; defaults to the runtime's fetch. */
    originFetch?: (request: Request) => Promise<Response>;
    /** Ring capacity override for tests; defaults to 10 000 (protocol default). */
    eventCapacity?: number;
}
export interface MirageHandler {
    fetch(request: Request, env?: Env): Promise<Response>;
    getEventStats(): EventStats;
}
/** Build a handler. `createHandler()` gives the production wiring; tests inject deps. */
export declare function createHandler(deps?: HandlerDeps): MirageHandler;
/** Stats of the module-level (default export) handler's event ring; for tests and ops probes. */
export declare function getEventStats(): EventStats;
declare const _default: {
    fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response>;
};
export default _default;
