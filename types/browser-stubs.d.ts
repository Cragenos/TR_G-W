// Browser globals used by the classic-script branches of the dual-env files.
// In the browser these come from i18n.js / rules.js / mask.js / parser.js
// loaded as plain scripts; TypeScript sees each file as its own CommonJS
// module, so they are declared here.
declare function t(key: string, lang?: string, params?: object): string;
declare function plural(lang: string, n: number, forms?: object): string;
declare function applyStaticTranslations(lang: string, root?: Document): void;
declare const EXPLANATION_RULES: any[];
declare function parsePlainLine(line: string): any;
declare const SEVERITY_LABELS: Record<string, string>;
declare const SEVERITY_LABELS_EN: Record<string, string>;
declare const MASKING_DEFAULTS: any;
declare const MASKING_SETTINGS_KEY: string;
declare const MAX_CUSTOM_PATTERNS: number;
declare function sanitizeMaskingSettings(value: any): any;
declare function maskingSettingsKey(settings: any): string;
declare function isValidMaskingPattern(pattern: string): boolean;
declare function hasNestedQuantifiers(pattern: string): boolean;
declare function createMasker(settings: any, lang?: string): any;
declare const AI_DEFAULTS: any;
declare const AI_PROVIDERS: Record<string, any>;
declare function explainEvent(event: any, lang?: string): any;
declare function explainHeadline(event: any, lang?: string): string;
declare function formatTime(value: any, lang?: string): string;
declare function formatTimeShort(value: any, lang?: string): string;
declare function parseLogText(text: string): { events: any[], unparsed: string[] };
declare function detectFormat(line: string): string;
declare function explainWithAI(event: any, explanation: any, config: any, fetchImpl?: any): Promise<string>;
declare function summarizeWithAI(groups: any[], config: any, fetchImpl?: any): Promise<string>;
declare const wasmApi: any;
declare function parseLogTextChunked(text: string): Promise<{ events: any[], unparsed: string[] }>;
declare function askAboutLogs(groups: any[], question: string, config: any, fetchImpl?: any): Promise<string>;
declare function buildSummaryMessages(groups: any[], lang?: string, maskText?: (text: string) => string, incidentLines?: string[], question?: string): Array<{ role: string, content: string }>;
declare function findHiddenContentLines(text: string): Array<{ line: number, kind: string, detail: string, snippet: string }>;
declare function auditLogForSocialEngineering(text: string): Array<{ line: number, category: string, kind: string, detail: string, snippet: string }>;
