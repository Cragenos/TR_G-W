// Browser globals used by the classic-script branches of the dual-env files.
// In the browser these come from i18n.js / rules.js loaded as plain scripts;
// TypeScript sees each file as its own CommonJS module, so they are declared here.
declare function t(key: string, lang?: string, params?: object): string;
declare function plural(lang: string, n: number, forms?: object): string;
declare function applyStaticTranslations(lang: string, root?: Document): void;
declare const EXPLANATION_RULES: any[];
