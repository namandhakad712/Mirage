export declare const SCANNER_PATHS: string[];
export declare const UA_SUSPICIOUS: string[];
export declare const UA_VERIFIED_BOTS: string[];
export declare const RESERVED_HOSTS: string[];
export declare const PROTECTED_ROUTES: string[];
export interface CatalogHoneytoken {
    id: string;
    format: string;
}
export interface CatalogEntry {
    id: string;
    persona: string;
    path: string;
    status: number;
    contentType: string;
    sizeCapBytes: number;
    body: string;
    leads: string[];
    honeytokens: CatalogHoneytoken[];
}
export interface CatalogPersona {
    id: string;
    story: string;
    headers: string[];
}
export interface Catalog {
    entries: CatalogEntry[];
    personas: CatalogPersona[];
}
export declare const CATALOG: Catalog;
