import type { CatalogEntry, CatalogPersona } from "./generated/data.js";
export interface RenderedDecoy {
    readonly body: string;
    readonly status: number;
    /** Complete header set: persona headers, Content-Type, then the noindex set. */
    readonly headers: [string, string][];
}
/** Render a decoy entry for one attacker session. Pure: no network, no clock (I3, I2). */
export declare function renderDecoy(entry: CatalogEntry, persona: CatalogPersona, sessionKey: string): RenderedDecoy;
