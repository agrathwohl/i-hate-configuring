import { defineConfig } from 'astro/config';
import { satteri } from '@astrojs/markdown-satteri';

const BASE = '/i-hate-configuring';
const ALERT = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/;

const docLinks = {
  name: 'doc-links',
  element: {
    filter: ['a'],
    visit(node, ctx) {
      const m = /^(?:\.\/)?([\w-]+)\.md(#.*)?$/.exec(node.properties?.href ?? '');
      if (m) ctx.setProperty(node, 'href', `${BASE}/${m[1] === 'README' ? '' : `${m[1]}/`}${m[2] ?? ''}`);
    },
  },
};

const alerts = {
  name: 'github-alerts',
  element: {
    filter: ['blockquote'],
    visit(node, ctx) {
      const p = node.children.find((c) => c.type === 'element');
      const text = p?.tagName === 'p' ? p.children[0] : undefined;
      const m = text?.type === 'text' ? ALERT.exec(text.value) : null;
      if (!m) return;
      const kind = m[1].toLowerCase();
      ctx.setField(text, 'value', text.value.slice(m[0].length));
      ctx.setProperty(node, 'className', ['alert', `alert-${kind}`]);
      ctx.prependChild(node, {
        type: 'element', tagName: 'p', properties: { className: ['alert-title'] },
        children: [{ type: 'element', tagName: 'span', properties: {}, children: [{ type: 'text', value: kind }] }],
      });
    },
  },
};

const tables = {
  name: 'table-wrap',
  element: {
    filter: ['table'],
    visit(node, ctx) {
      ctx.wrapNode(node, { type: 'element', tagName: 'div', properties: { className: ['table-wrap'] }, children: [] });
    },
  },
};

export default defineConfig({
  site: 'https://agrathwohl.github.io',
  base: BASE,
  markdown: {
    processor: satteri({ hastPlugins: [docLinks, alerts, tables] }),
    shikiConfig: { theme: 'css-variables' },
  },
});
