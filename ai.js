const AI_DEFAULTS = { endpoint: 'http://localhost:11434/v1', model: 'llama3.2' };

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
 * Send chat messages to an OpenAI-compatible endpoint.
 * @param {Array<{role: string, content: string}>} messages
 * @param {{endpoint: string, model: string, apiKey?: string}} config
 * @param {Function} fetchImpl
 * @returns {Promise<string>}
 */
async function chatCompletion(messages, config, fetchImpl = fetch) {
  const endpoint = (config.endpoint || AI_DEFAULTS.endpoint).replace(/\/+$/, '');
  const headers = { 'Content-Type': 'application/json' };
  if (config.apiKey) headers.Authorization = `Bearer ${config.apiKey}`;

  let response;
  try {
    response = await fetchImpl(`${endpoint}/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: config.model || AI_DEFAULTS.model,
        messages,
        temperature: 0.2,
        max_tokens: 300,
      }),
    });
  } catch (err) {
    throw new Error('Nie udało się połączyć z modelem - sprawdź adres endpointu i czy model działa');
  }

  if (!response.ok) throw new Error(`Model odpowiedział błędem (HTTP ${response.status})`);
  const data = await response.json();
  const content = data?.choices?.[0]?.message?.content;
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
  module.exports = { AI_DEFAULTS, buildAIMessages, explainWithAI, buildSummaryMessages, summarizeWithAI };
}
