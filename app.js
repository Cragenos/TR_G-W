const RENDER_BATCH = 100;

/**
 * @param {import('./parser.js').LogEvent[]} events
 * @param {{onlyImportant?: boolean, query?: string}} [options]
 * @returns {import('./parser.js').LogEvent[]}
 */
function filterEvents(events, options = {}) {
  const onlyImportant = options.onlyImportant ?? false;
  const query = (options.query ?? '').trim().toLowerCase();
  return events.filter((ev) => {
    if (onlyImportant && ev.severity !== 'warning' && ev.severity !== 'critical') return false;
    if (!query) return true;
    const haystack = [ev.host, ev.message, ev.raw, ev.rule ? ev.rule.name : null]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return haystack.includes(query);
  });
}

/**
 * @param {import('./parser.js').LogEvent[]} events
 * @returns {{total: number, important: number, bySeverity: {info: number, notice: number, warning: number, critical: number}}}
 */
function summarize(events) {
  const bySeverity = { info: 0, notice: 0, warning: 0, critical: 0 };
  for (const ev of events) bySeverity[ev.severity]++;
  return {
    total: events.length,
    important: bySeverity.warning + bySeverity.critical,
    bySeverity,
  };
}

/**
 * Polish plural form: 1 -> one, 2-4 (except 12-14) -> few, otherwise many.
 * @param {number} n
 * @param {string} one
 * @param {string} few
 * @param {string} many
 * @returns {string}
 */
function pluralPL(n, one, few, many) {
  if (n === 1) return one;
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 >= 2 && mod10 <= 4 && !(mod100 >= 12 && mod100 <= 14)) return few;
  return many;
}

/**
 * @param {'light'|'dark'} theme
 * @returns {'light'|'dark'}
 */
function nextTheme(theme) {
  return theme === 'dark' ? 'light' : 'dark';
}

const THEME_KEY = 'theme';

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const button = document.getElementById('theme-toggle');
  if (button) button.textContent = theme === 'dark' ? 'Jasny motyw' : 'Ciemny motyw';
}

function initTheme() {
  let theme = 'light';
  try {
    theme = localStorage.getItem(THEME_KEY) || 'light';
  } catch (e) { /* storage may be blocked - keep default */ }
  applyTheme(theme);
  document.getElementById('theme-toggle').addEventListener('click', () => {
    const theme = nextTheme(document.documentElement.dataset.theme || 'light');
    applyTheme(theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (e) { /* ignore */ }
  });
}

// ---------------------------------------------------------------------------
// DOM layer - only runs in the browser.
// ---------------------------------------------------------------------------

const CONFIDENCE_LABELS = { certain: 'pewne', likely: 'prawdopodobne', unknown: 'nierozpoznane' };

let allEvents = [];
let unparsedCount = 0;
let renderedCount = 0;
let visibleEvents = [];

function createElement(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderEventCard(event) {
  const explanation = explainEvent(event);
  const card = createElement('article', `event-card severity--${event.severity}`);

  const top = createElement('div', 'event-card__top');
  const badge = createElement('span', `severity-badge severity-badge--${event.severity}`, SEVERITY_LABELS[event.severity]);
  const headline = createElement('h3', 'event-headline', explanation.headline);
  const confidence = createElement('span', `confidence confidence--${explanation.confidence}`, CONFIDENCE_LABELS[explanation.confidence]);
  top.append(badge, headline, confidence);
  card.append(top);

  card.append(createElement('p', 'event-detail', explanation.detail));

  if (explanation.facts.length) {
    const facts = createElement('div', 'event-facts');
    for (const fact of explanation.facts) {
      const span = createElement('span', 'fact');
      span.append(createElement('b', null, `${fact.label}: `), document.createTextNode(fact.value));
      facts.append(span);
    }
    card.append(facts);
  }

  const details = createElement('details', 'event-raw');
  details.append(createElement('summary', null, 'Pokaż szczegóły'));
  details.append(createElement('pre', null, event.raw));
  const extraKeys = Object.keys(event.extra);
  if (extraKeys.length) {
    const list = createElement('ul', 'event-extra');
    for (const key of extraKeys) {
      list.append(createElement('li', null, `${key}: ${event.extra[key]}`));
    }
    details.append(list);
  }
  card.append(details);

  const aiEnabled = document.getElementById('ai-enabled');
  if (aiEnabled && aiEnabled.checked) {
    card.append(createAIButton(event, explanation, card));
  }

  return card;
}

function aiConfigFromForm() {
  return {
    endpoint: document.getElementById('ai-endpoint').value.trim() || AI_DEFAULTS.endpoint,
    model: document.getElementById('ai-model').value.trim() || AI_DEFAULTS.model,
    apiKey: document.getElementById('ai-key').value || undefined,
  };
}

function createAIButton(event, explanation, card) {
  const button = createElement('button', 'ai-button', 'Wyjaśnij przez AI');
  button.addEventListener('click', async () => {
    button.disabled = true;
    button.textContent = 'Liczę...';
    try {
      const answer = await explainWithAI(event, explanation, aiConfigFromForm());
      card.append(createElement('p', 'ai-explanation', `Wyjaśnienie AI: ${answer}`));
      button.remove();
    } catch (err) {
      card.append(createElement('p', 'ai-error', `AI nie odpowiedziało: ${err.message}`));
      button.disabled = false;
      button.textContent = 'Wyjaśnij przez AI';
    }
  });
  return button;
}

function renderMore() {
  const results = document.getElementById('results');
  const slice = visibleEvents.slice(renderedCount, renderedCount + RENDER_BATCH);
  for (const event of slice) results.append(renderEventCard(event));
  renderedCount += slice.length;

  const oldButton = document.getElementById('more-btn');
  if (oldButton) oldButton.remove();
  if (renderedCount < visibleEvents.length) {
    const button = createElement('button', 'more-btn', `Pokaż więcej (${visibleEvents.length - renderedCount})`);
    button.id = 'more-btn';
    button.addEventListener('click', renderMore);
    results.append(button);
  }
}

function renderResults(events) {
  visibleEvents = events;
  renderedCount = 0;
  document.getElementById('results').innerHTML = '';
  renderMore();
}

function updateSummary() {
  const summary = document.getElementById('summary');
  const counts = summarize(allEvents);
  const parts = [
    `${counts.total} ${pluralPL(counts.total, 'zdarzenie', 'zdarzenia', 'zdarzeń')}`,
    `${counts.important} ${pluralPL(counts.important, 'wymaga uwagi', 'wymagają uwagi', 'wymaga uwagi')}`,
  ];
  if (unparsedCount) {
    parts.push(`${unparsedCount} ${pluralPL(unparsedCount, 'linia nierozpoznana', 'linie nierozpoznane', 'linii nierozpoznanych')}`);
  }
  document.getElementById('summary-counts').textContent = parts.join(' · ');
  summary.hidden = allEvents.length === 0 && unparsedCount === 0;
}

function refresh() {
  const onlyImportantEl = document.getElementById('only-important');
  const queryEl = document.getElementById('query');
  const filtered = filterEvents(allEvents, {
    onlyImportant: onlyImportantEl ? onlyImportantEl.checked : false,
    query: queryEl ? queryEl.value : '',
  });
  renderResults(filtered);
  updateSummary();
}

function translateInput() {
  const text = document.getElementById('log-input').value;
  const { events, unparsed } = parseLogText(text);
  allEvents = events;
  unparsedCount = unparsed.length;
  refresh();
}

function readFileIntoTextarea(file) {
  const status = document.getElementById('file-status');
  const reader = new FileReader();
  reader.onload = () => {
    document.getElementById('log-input').value = reader.result;
    translateInput();
    if (status) status.textContent = `Wczytano: ${file.name}`;
  };
  reader.onerror = () => {
    if (status) status.textContent = `Nie udało się wczytać pliku: ${file.name}`;
  };
  reader.readAsText(file);
}

function init() {
  const textarea = document.getElementById('log-input');
  initTheme();
  document.getElementById('translate-btn').addEventListener('click', translateInput);
  document.getElementById('query').addEventListener('input', refresh);
  document.getElementById('only-important').addEventListener('change', refresh);
  document.getElementById('ai-endpoint').value = AI_DEFAULTS.endpoint;
  document.getElementById('ai-model').value = AI_DEFAULTS.model;
  document.getElementById('ai-enabled').addEventListener('change', refresh);
  document.getElementById('file-input').addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) readFileIntoTextarea(file);
    e.target.value = '';
  });
  document.getElementById('clear-btn').addEventListener('click', () => {
    textarea.value = '';
    allEvents = [];
    unparsedCount = 0;
    document.getElementById('file-status').textContent = '';
    refresh();
  });
  textarea.addEventListener('dragover', (e) => {
    e.preventDefault();
    textarea.classList.add('dragging');
  });
  textarea.addEventListener('dragleave', () => textarea.classList.remove('dragging'));
  textarea.addEventListener('drop', (e) => {
    e.preventDefault();
    textarea.classList.remove('dragging');
    const file = e.dataTransfer.files[0];
    if (file) readFileIntoTextarea(file);
  });
}

if (typeof document !== 'undefined') {
  init();
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { filterEvents, summarize, pluralPL, nextTheme, RENDER_BATCH };
}
