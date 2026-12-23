// OpenVAPT tools for AI assistants (WebMCP, https://webmachinelearning.github.io/webmcp/).
// An assistant in the visitor's browser can search the check catalogue, read
// one check and read the open page. Every tool only reads this website's own
// public files. Nothing is submitted, stored or sent, and no other host is
// contacted. In a browser without WebMCP this script does nothing.
(() => {
  'use strict';
  const context = document.modelContext || navigator.modelContext;
  if (!context) return;

  const LIMIT = 8000;
  const tidy = (value, max = LIMIT) => {
    const text = String(value ?? '').replace(/\s+/g, ' ').trim();
    return text.length > max ? text.slice(0, max) + ' [cut]' : text;
  };
  const reply = (value) => ({ content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 1) }] });
  const refuse = (reason) => ({ content: [{ type: 'text', text: 'Error: ' + reason }], isError: true });

  // Returns a URL on this website, or null for any other address.
  const local = (address) => {
    try {
      const url = new URL(String(address), location.origin + '/');
      return url.origin === location.origin && url.protocol === location.protocol ? url : null;
    } catch { return null; }
  };
  const read = async (path) => {
    const answer = await fetch(local(path), { credentials: 'omit', redirect: 'error' });
    if (!answer.ok) throw new Error(path + ' answered ' + answer.status);
    return answer.text();
  };

  const main = () => document.querySelector('main') || document.body;
  const headings = () => [...main().querySelectorAll('h1, h2, h3')].filter((h) => h.getClientRects().length);
  const findHeading = (wanted) => {
    const key = tidy(wanted, 120).replace(/^#/, '').toLowerCase();
    if (!key) return null;
    return headings().find((h) => h.id.toLowerCase() === key) || headings().find((h) => h.textContent.toLowerCase().includes(key)) || null;
  };
  // The text from a heading up to the next heading of the same or a higher level.
  const textUnder = (heading) => {
    const all = headings();
    const next = all.slice(all.indexOf(heading) + 1).find((h) => h.tagName <= heading.tagName);
    const range = document.createRange();
    range.setStartBefore(heading);
    if (next) range.setEndBefore(next); else range.setEndAfter(main().lastChild);
    return tidy(range.toString());
  };

  const words = (text) => tidy(text, 200).toLowerCase().split(' ').filter(Boolean);
  const text = (description) => ({ type: 'string', maxLength: 200, description });
  const tools = [
    ['find_checks', 'Search the OpenVAPT check catalogue by words, severity or domain. Returns ids, titles, severities and page addresses.',
      { query: text('Words to look for, for example "ssh root login". Leave empty to list by severity or domain.'),
        severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
        domain: { type: 'string', enum: ['host', 'network', 'web'] } }, [], true,
      async ({ query, severity, domain }) => {
        const list = JSON.parse(await read('/checks/catalogue.json')).checks;
        const wanted = words(query);
        const found = list.filter((c) => (!severity || c.severity === severity) && (!domain || c.domain === domain)
          && wanted.every((w) => (c.id + ' ' + c.title + ' ' + (c.summary || '')).toLowerCase().includes(w)));
        return { total: found.length, checks: found.slice(0, 40).map((c) => ({ id: c.id, title: c.title, severity: c.severity, url: location.origin + '/checks/' + c.id + '.html' })) };
      }],
    ['read_check', 'Read the full documentation of one OpenVAPT check: what it looks at, why it matters, how to fix it and how to verify the fix.',
      { id: text('Check id, for example HOST-SSH-001.') }, ['id'], true,
      async ({ id }) => {
        const name = String(id || '').trim().toUpperCase();
        if (!/^[A-Z0-9]+(-[A-Z0-9]+)+$/.test(name)) throw new Error('that is not a check id; use find_checks first');
        return (await read('/checks/' + name + '.md')).slice(0, 20000);
      }],
    ['get_site_overview', 'What OpenVAPT is, what it does not do, and where the main pages are, from the llms.txt file of this site.',
      {}, [], true, async () => (await read('/llms.txt')).slice(0, LIMIT)],
    ['list_site_pages', 'List the public pages of this website from its sitemap, optionally only addresses that contain a word.',
      { keyword: text('Optional word in the address, for example "academy".') }, [], true,
      async ({ keyword }) => {
        const pages = [...(await read('/sitemap.xml')).matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]).filter((u) => u.toLowerCase().includes(tidy(keyword, 80).toLowerCase()));
        return { total: pages.length, pages: pages.slice(0, 200) };
      }],
    ['get_faq', 'The questions and answers on the FAQ page.', {}, [], true, async () => (await read('/faq.md')).slice(0, 40000)],
    ['get_page_sections', 'The headings of the open page, in order.', {}, [], true,
      () => ({ page: location.pathname, title: document.title, sections: headings().map((h) => ({ level: Number(h.tagName[1]), id: h.id, text: tidy(h.textContent, 160) })) })],
    ['read_page_section', 'Read the text under one heading of the open page.',
      { section: text('A heading id or words from the heading.') }, ['section'], true,
      ({ section }) => {
        const heading = findHeading(section);
        if (!heading) throw new Error('no heading matches; call get_page_sections');
        return textUnder(heading);
      }],
    ['go_to_section', 'Scroll the open page to one heading so the visitor can see it.',
      { section: text('A heading id or words from the heading.') }, ['section'], false,
      ({ section }) => {
        const heading = findHeading(section);
        if (!heading) throw new Error('no heading matches; call get_page_sections');
        heading.scrollIntoView({ block: 'start' });
        return 'The page now shows: ' + tidy(heading.textContent, 160);
      }],
    ['open_site_page', 'Open another page of this website in the current tab.',
      { url: text('A path or address on this website, for example /download.html.') }, ['url'], false,
      async ({ url }) => {
        const target = local(url);
        const pages = [...(await read('/sitemap.xml')).matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => new URL(m[1]).pathname);
        if (!target || !url || !pages.includes(target.pathname)) throw new Error('only public pages of this website can be opened; use list_site_pages');
        setTimeout(() => location.assign(target.href), 60);
        return 'Opening ' + target.pathname;
      }],
  ];

  for (const [name, description, properties, required, readOnlyHint, run] of tools) {
    const title = name.split('_').map((w) => (w === 'faq' ? 'FAQ' : w[0].toUpperCase() + w.slice(1))).join(' ');
    const tool = {
      name, title, description, annotations: { readOnlyHint },
      inputSchema: { type: 'object', properties, required, additionalProperties: false },
      execute: async (input) => { try { return reply(await run(input || {})); } catch (error) { return refuse(tidy(error && error.message, 300)); } },
    };
    try { Promise.resolve(context.registerTool(tool)).catch(() => {}); } catch { /* already registered, or an older draft */ }
  }
})();
