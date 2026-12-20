// Minimal Node globals used by the classic scripts when they run as modules.
declare function require(id: string): any;
declare const module: { exports: any };
declare const __dirname: string;
declare const __filename: string;
declare class Buffer extends Uint8Array {}
