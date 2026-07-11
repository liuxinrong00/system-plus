import { formatCount, formatLatency, formatUtc, statusPresentation } from './state.mjs';

let generatedId = 0;

/** @returns {string} */
export function nextDomId() {
  generatedId += 1;
  return `console-${generatedId}`;
}

/** @param {unknown} value @returns {Node[]} */
function childNodes(value) {
  if (value === null || value === undefined || value === false) return [];
  if (value instanceof Node) return [value];
  if (Array.isArray(value)) return value.flatMap(childNodes);
  return [document.createTextNode(String(value))];
}

/**
 * Create trusted structure while always assigning text as a text node. Callers
 * must pass only local constant attribute names; external values remain text.
 * @param {keyof HTMLElementTagNameMap} tag
 * @param {{className?: string, text?: unknown, attrs?: Record<string, string | number | boolean | null | undefined>}} options
 * @param {unknown} children
 * @returns {HTMLElement}
 */
export function element(tag, options = {}, children = []) {
  const node = document.createElement(tag);
  if (options.className) node.className = options.className;
  if (options.text !== undefined && options.text !== null) node.append(document.createTextNode(String(options.text)));
  for (const [name, value] of Object.entries(options.attrs ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (value === true) node.setAttribute(name, '');
    else node.setAttribute(name, String(value));
  }
  node.append(...childNodes(children));
  return node;
}

/** @param {unknown} value @param {string} dimension @returns {HTMLElement} */
export function statusBadge(value, dimension = 'Status') {
  const presentation = statusPresentation(value);
  const badge = element('span', {
    className: `status status--${presentation.tone}`,
    attrs: { title: `${dimension}: ${presentation.label}` },
  });
  badge.append(
    element('span', { className: 'status__icon', text: presentation.icon, attrs: { 'aria-hidden': 'true' } }),
    element('span', { className: 'status__text', text: presentation.label }),
  );
  return badge;
}

/** @param {unknown} value @returns {HTMLElement} */
export function utcTime(value) {
  const text = formatUtc(value);
  return element('time', {
    className: 'time',
    text,
    attrs: Number.isSafeInteger(value) && value >= 0 ? { datetime: new Date(value).toISOString() } : {},
  });
}

/** @param {unknown} value @returns {string} */
export function enabledText(value) {
  if (value === true) return 'Enabled';
  if (value === false) return 'Disabled';
  return 'Unknown';
}

/** @param {unknown} value @returns {HTMLElement} */
export function mono(value) {
  return element('span', { className: 'mono', text: value ?? 'Unknown' });
}

/** @param {string} href @param {unknown} label @param {string} className */
export function routeLink(href, label, className = '') {
  return element('a', { className, text: label, attrs: { href, 'data-route-link': 'true' } });
}

/**
 * @param {string} title
 * @param {string} description
 * @param {unknown} actions
 */
export function pageHeader(title, description, actions = []) {
  const wrapper = element('header', { className: 'page-header' });
  const copy = element('div', { className: 'page-header__copy' }, [
    element('h1', { text: title, attrs: { tabindex: '-1' } }),
    element('p', { className: 'page-intro', text: description }),
  ]);
  wrapper.append(copy, element('div', { className: 'page-header__actions' }, actions));
  return wrapper;
}

/** @param {string} title @param {Array<{term: string, detail: unknown, mono?: boolean}>} entries */
export function definitionSection(title, entries) {
  const headingId = nextDomId();
  const section = element('section', { className: 'panel', attrs: { 'aria-labelledby': headingId } });
  section.append(element('h2', { text: title, attrs: { id: headingId } }));
  const list = element('dl', { className: 'definition-grid' });
  for (const entry of entries) {
    list.append(
      element('dt', { text: entry.term }),
      element('dd', {}, entry.mono ? mono(entry.detail) : entry.detail),
    );
  }
  section.append(list);
  return section;
}

/**
 * @param {{key: string, title?: string, message?: string, safeMessage?: string, requestId?: string, retryAfterMs?: number | null, presentation?: {title: string, message: string, tone: string, icon: string}} | null} problem
 */
export function problemNotice(problem) {
  const presentation = problem?.presentation ?? {
    title: problem?.title ?? 'Request failed',
    message: problem?.safeMessage ?? problem?.message ?? 'The request could not be completed safely.',
    tone: 'danger',
    icon: '×',
  };
  const section = element('section', {
    className: `state-notice state-notice--${presentation.tone}`,
    attrs: { role: presentation.tone === 'danger' ? 'alert' : 'status', 'aria-labelledby': nextDomId() },
  });
  const headingId = section.getAttribute('aria-labelledby');
  section.append(
    element('div', { className: 'state-notice__icon', text: presentation.icon, attrs: { 'aria-hidden': 'true' } }),
    element('div', { className: 'state-notice__body' }, [
      element('h2', { text: presentation.title, attrs: { id: headingId } }),
      element('p', { text: presentation.message }),
    ]),
  );
  const body = section.querySelector('.state-notice__body');
  if (problem?.retryAfterMs) body?.append(element('p', { text: `Retry window: about ${Math.ceil(problem.retryAfterMs / 1_000)} seconds.` }));
  if (problem?.requestId) body?.append(element('p', {}, ['Request ID: ', mono(problem.requestId)]));
  return section;
}

/** @param {'loading'|'empty'|'filtered-empty'|'stale'|'partial'|'error'|'ready'} state @param {object} options */
export function collectionNotice(state, options = {}) {
  switch (state) {
    case 'loading':
      return element('p', { className: 'inline-state', text: 'Loading current evidence…', attrs: { role: 'status' } });
    case 'empty':
      return element('p', { className: 'inline-state', text: options.emptyMessage ?? 'No records have been observed yet.' });
    case 'filtered-empty':
      return element('div', { className: 'inline-state' }, [
        element('p', { text: 'No records match the active filters.' }),
        options.clearHref ? routeLink(options.clearHref, 'Clear filters', 'text-link') : null,
      ]);
    case 'stale':
      return element('p', { className: 'data-warning', text: 'Stale evidence — the last known rows remain visible and must not be treated as current.', attrs: { role: 'status' } });
    case 'partial':
      return element('p', { className: 'data-warning', text: 'Partial result — available rows remain visible; some evidence could not be refreshed.', attrs: { role: 'status' } });
    case 'error':
      return options.problem ? problemNotice(options.problem) : problemNotice(null);
    default:
      return null;
  }
}

/**
 * @template T
 * @param {{caption: string, columns: Array<{key: string, label: string, rowHeader?: boolean, sortable?: boolean, render: (item: T) => unknown}>, items: readonly T[], loading?: boolean, emptyState?: 'empty'|'filtered-empty'|'error', emptyMessage?: string, clearHref?: string, problem?: object | null, sort?: {key: string, direction: 'ascending'|'descending'}, onSort?: (key: string, direction: 'ascending'|'descending') => void}} options
 */
export function dataTable(options) {
  const labelId = nextDomId();
  const region = element('div', {
    className: 'table-region',
    attrs: { role: 'region', 'aria-labelledby': labelId, tabindex: '0' },
  });
  const table = element('table', { attrs: { 'aria-busy': options.loading ? 'true' : 'false' } });
  table.append(element('caption', { className: 'sr-only', text: options.caption, attrs: { id: labelId } }));
  const headerRow = element('tr');
  for (const column of options.columns) {
    const isCurrentSort = options.sort?.key === column.key;
    const header = element('th', {
      attrs: {
        scope: 'col',
        'aria-sort': isCurrentSort ? options.sort.direction : undefined,
      },
    });
    if (column.sortable && options.onSort) {
      const nextDirection = isCurrentSort && options.sort?.direction === 'ascending' ? 'descending' : 'ascending';
      const button = element('button', {
        className: 'table-sort',
        text: column.label,
        attrs: { type: 'button', 'aria-label': `Sort by ${column.label}, ${nextDirection}` },
      });
      button.addEventListener('click', () => options.onSort?.(column.key, nextDirection));
      header.append(button);
    } else {
      header.append(document.createTextNode(column.label));
    }
    headerRow.append(header);
  }
  table.append(element('thead', {}, headerRow));

  const body = element('tbody');
  if (options.loading && options.items.length === 0) {
    for (let rowIndex = 0; rowIndex < 3; rowIndex += 1) {
      const row = element('tr', { attrs: { 'aria-hidden': 'true' } });
      for (const column of options.columns) {
        const cell = element(column.rowHeader ? 'th' : 'td', { attrs: column.rowHeader ? { scope: 'row' } : {} });
        cell.append(element('span', { className: 'skeleton-block', text: 'Loading evidence' }));
        row.append(cell);
      }
      body.append(row);
    }
  } else if (options.items.length === 0) {
    const cell = element('td', { attrs: { colspan: String(options.columns.length) } });
    cell.append(collectionNotice(options.emptyState ?? 'empty', {
      emptyMessage: options.emptyMessage,
      clearHref: options.clearHref,
      problem: options.problem,
    }));
    body.append(element('tr', {}, cell));
  } else {
    for (const item of options.items) {
      const row = element('tr');
      for (const column of options.columns) {
        const cell = element(column.rowHeader ? 'th' : 'td', { attrs: column.rowHeader ? { scope: 'row' } : {} });
        cell.append(...childNodes(column.render(item)));
        row.append(cell);
      }
      body.append(row);
    }
  }
  table.append(body);
  region.append(table);
  return region;
}

/** @param {{action: string, query: string, placeholder?: string, label?: string, extra?: Array<{name: string, value: string}>}} options */
export function filterForm(options) {
  const inputId = nextDomId();
  const form = element('form', {
    className: 'filter-form',
    attrs: { method: 'get', action: options.action, role: 'search', 'data-navigation-form': 'true' },
  });
  form.append(
    element('label', { text: options.label ?? 'Filter records', attrs: { for: inputId } }),
    element('div', { className: 'filter-form__controls' }, [
      element('input', {
        attrs: {
          id: inputId,
          name: 'q',
          type: 'search',
          value: options.query,
          placeholder: options.placeholder ?? 'Alias, state, or identifier',
          maxlength: '100',
        },
      }),
      ...(options.extra ?? []).map((entry) => element('input', { attrs: { type: 'hidden', name: entry.name, value: entry.value } })),
      element('button', { className: 'button button--secondary', text: 'Apply filter', attrs: { type: 'submit' } }),
      options.query ? routeLink(options.action, 'Clear', 'button button--quiet') : null,
    ]),
  );
  return form;
}

/** @param {string} label @param {() => void} onClick @param {{kind?: 'primary'|'secondary'|'danger'|'quiet', disabled?: boolean, reason?: string, type?: 'button'|'submit'}} options */
export function actionButton(label, onClick, options = {}) {
  const button = element('button', {
    className: `button button--${options.kind ?? 'primary'}`,
    text: label,
    attrs: { type: options.type ?? 'button', disabled: options.disabled || undefined },
  });
  if (!options.disabled) button.addEventListener('click', onClick);
  if (options.disabled && options.reason) {
    const reasonId = nextDomId();
    button.setAttribute('aria-describedby', reasonId);
    return element('span', { className: 'denied-action' }, [
      button,
      element('span', { className: 'denied-action__reason', text: options.reason, attrs: { id: reasonId } }),
    ]);
  }
  return button;
}

/** @param {Array<{message: string, fieldId?: string}>} errors */
export function errorSummary(errors) {
  const headingId = nextDomId();
  const summary = element('div', {
    className: 'error-summary',
    attrs: { role: 'alert', tabindex: '-1', 'aria-labelledby': headingId },
  });
  summary.append(element('h2', { text: 'There is a problem', attrs: { id: headingId } }));
  const list = element('ul');
  for (const error of errors) {
    const safeFieldId = error.fieldId && /^[A-Za-z][A-Za-z0-9_-]{0,99}$/.test(error.fieldId) ? error.fieldId : null;
    list.append(element('li', {}, safeFieldId ? element('a', { text: error.message, attrs: { href: `#${safeFieldId}` } }) : error.message));
  }
  summary.append(list);
  return summary;
}

/** @param {HTMLFormElement} form @param {Array<{message: string, fieldId?: string}>} errors */
export function showFormErrors(form, errors) {
  form.querySelector('.error-summary')?.remove();
  if (errors.length === 0) return;
  const summary = errorSummary(errors);
  form.prepend(summary);
  summary.focus();
}

/** @param {HTMLFormElement} form @param {boolean} busy @param {string} busyLabel */
export function setFormBusy(form, busy, busyLabel = 'Submitting…') {
  form.setAttribute('aria-busy', busy ? 'true' : 'false');
  for (const control of form.elements) {
    if (control instanceof HTMLButtonElement || control instanceof HTMLInputElement || control instanceof HTMLSelectElement || control instanceof HTMLTextAreaElement) {
      if (busy) {
        control.dataset.wasDisabled = control.disabled ? 'true' : 'false';
        control.disabled = true;
      } else if (control.dataset.wasDisabled === 'false') {
        control.disabled = false;
        delete control.dataset.wasDisabled;
      }
    }
  }
  const submit = form.querySelector('[type="submit"]');
  if (submit instanceof HTMLButtonElement) {
    if (busy) {
      submit.dataset.label = submit.textContent ?? '';
      submit.textContent = busyLabel;
    } else if (submit.dataset.label) {
      submit.textContent = submit.dataset.label;
      delete submit.dataset.label;
    }
  }
}

/** @param {HTMLElement} main @param {Node} content */
export function mountRoute(main, content) {
  main.replaceChildren(content);
  const heading = main.querySelector('h1');
  if (heading instanceof HTMLElement) heading.focus({ preventScroll: true });
}

/** @param {HTMLElement} region */
export function createAnnouncer(region) {
  let timer = 0;
  let pending = '';
  return (message) => {
    pending = String(message);
    globalThis.clearTimeout(timer);
    timer = globalThis.setTimeout(() => {
      region.textContent = pending;
    }, 250);
  };
}

export const formatters = Object.freeze({ count: formatCount, latency: formatLatency, utc: formatUtc });
