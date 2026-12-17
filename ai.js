const AI_DEFAULTS = { provider: 'openai', endpoint: 'http://localhost:11434/v1', model: 'llama3.2' };

const AI_PROVIDERS = {
  openai: { label: 'OpenAI-compatible (Ollama, OpenAI, ...)', defaultEndpoint: 'http://localhost:11434/v1', defaultModel: 'llama3.2' },
  gemini: { label: 'Google Gemini', defaultEndpoint: 'https://generativelanguage.googleapis.com/v1beta', defaultModel: 'gemini-2.0-flash' },
};

const AI_SYSTEM_PROMPT = 'Jesteś pomocnikiem, który tłumaczy techniczne logi osobom nietechnicznym. Odpowiadaj po polsku, krótko (2-3 zdania), bez żargonu. Wyjaśnij, co się stało i czy to ważne.';

/**
 * @param {import('./parser.js').LogEvent} event
 * @param {import('./explain.js').Explanation} explanation
 * @returns {Array<{role: 'system'|'user', content: string}>}
 */
function buildAIMessages(event, explanation) {
  const facts = explanation.facts.map((f) => `${f.label}: ${f.value}`).join('\n');
  let userContent = `Surowy log:\n${event.raw}\n\nWstępne wyjaśnienie: ${explanation.headline}`;
  if (facts) userContent += `\n\nFakty:\n${facts}`;
  return [
    { role: 'system', content: AI_SYSTEM_PROMPT },
    { role: 'user', content: userContent },
  ];
}

/**
 * Build the HTTP request for the configured provider.
 * @param {Array<{role: string, content: string}>} messages
 * @param {{provider?: string, endpoint: string, model: string, apiKey?: string}} config
 * @returns {{url: string, options: {method: string, headers: object, body: string}}}
 */
function buildProviderRequest(messages, config) {
  const provider = config.provider || 'openai';
  const endpoint = (config.endpoint || AI_DEFAULTS.endpoint).replace(/\/+$/, '');
  const model = config.model || AI_DEFAULTS.model;

  if (provider === 'gemini') {
    const system = messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n');
    const contents = messages
      .filter((m) => m.role !== 'system')
      .map((m) => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }));
    const body = { contents };
    if (system) body.systemInstruction = { parts: [{ text: system }] };
    const key = config.apiKey ? `?key=${encodeURIComponent(config.apiKey)}` : '';
    return {
      url: `${endpoint}/models/${model}:generateContent${key}`,
      options: { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
    };
  }

  const headers = { 'Content-Type': 'application/json' };
  if (config.apiKey) headers.Authorization = `Bearer ${config.apiKey}`;
  return {
    url: `${endpoint}/chat/completions`,
    options: {
      method: 'POST',
      headers,
      body: JSON.stringify({ model, messages, temperature: 0.2, max_tokens: 300 }),
    },
  };
}

function parseProviderResponse(provider, data) {
  if (provider === 'gemini') return data?.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
  return data?.choices?.[0]?.message?.content ?? '';
}

/**
 * Send chat messages to the configured provider.
 * @param {Array<{role: string, content: string}>} messages
 * @param {{provider?: string, endpoint: string, model: string, apiKey?: string}} config
 * @param {Function} fetchImpl
 * @returns {Promise<string>}
 */
async function chatCompletion(messages, config, fetchImpl = fetch) {
  const provider = config.provider || 'openai';
  const { url, options } = buildProviderRequest(messages, config);

  let response;
  try {
    response = await fetchImpl(url, options);
  } catch (err) {
    throw new Error('Nie udało się połączyć z modelem - sprawdź adres endpointu i czy model działa');
  }

  if (!response.ok) throw new Error(`Model odpowiedział błędem (HTTP ${response.status})`);
  const data = await response.json();
  const content = parseProviderResponse(provider, data);
  if (!content) throw new Error('Model zwrócił pustą odpowiedź');
  return content.trim();
}

/**
 * Ask an OpenAI-compatible model to explain one event.
 * @param {import('./parser.js').LogEvent} event
 * @param {import('./explain.js').Explanation} explanation
 * @param {{endpoint: string, model: string, apiKey?: string}} config
 * @param {Function} [fetchImpl]
 * @returns {Promise<string>}
 */
async function explainWithAI(event, explanation, config, fetchImpl = fetch) {
  return chatCompletion(buildAIMessages(event, explanation), config, fetchImpl);
}

/**
 * Build a digest of grouped events for a whole-file summary.
 * Only the first raw line of each group is sent - never the whole file.
 * @param {Array<{headline: string, host: string|null, items: import('./parser.js').LogEvent[]}>} groups
 * @returns {Array<{role: 'system'|'user', content: string}>}
 */
function buildSummaryMessages(groups) {
  const digest = groups.map((group) => {
    const first = String(group.items[0].raw).split('\n')[0].slice(0, 300);
    return `- ${group.headline} (${group.items.length}×, host: ${group.host ?? '?'}): ${first}`;
  }).join('\n');
  return [
    { role: 'system', content: 'Jesteś pomocnikiem, który tłumaczy techniczne logi osobom nietechnicznym. Odpowiadaj po polsku, krótko (3-5 zdań), bez żargonu. Podsumuj, co się ogólnie wydarzyło i co wymaga uwagi.' },
    { role: 'user', content: `Pogrupowane zdarzenia z logów:\n${digest}` },
  ];
}

/**
 * @param {Array<{headline: string, host: string|null, items: import('./parser.js').LogEvent[]}>} groups
 * @param {{endpoint: string, model: string, apiKey?: string}} config
 * @param {Function} [fetchImpl]
 * @returns {Promise<string>}
 */
async function summarizeWithAI(groups, config, fetchImpl = fetch) {
  return chatCompletion(buildSummaryMessages(groups), config, fetchImpl);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { AI_DEFAULTS, AI_PROVIDERS, buildAIMessages, explainWithAI, buildSummaryMessages, summarizeWithAI };
}
