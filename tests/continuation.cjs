const { test } = require('node:test');
const assert = require('node:assert/strict');
const { existsSync, readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { chromium } = require('playwright');

test('URL comments load into their original slot and preserve each source context', async () => {
  const browser = await chromium.launch({ headless: true, channel: process.env.XOVER_TEST_BROWSER_CHANNEL || 'chrome' });
  try {
    const page = await browser.newPage();
    const calls = [];
    let fail = true;
    await page.route('**/*', async route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.pathname === '/test.html') return route.fulfill({ contentType: 'text/html', body: '<script src="/xo.js"></script><script>xover.init.dom = async function() {};</script>' });
      if (url.pathname === '/xo.js') return route.fulfill({ contentType: 'text/javascript', body: readFileSync(resolve(__dirname, '../xo.js')) });
      if (url.pathname.startsWith('/polyfills/')) {
        const file = resolve(__dirname, '..' + url.pathname);
        if (existsSync(file)) return route.fulfill({ contentType: file.endsWith('.wasm') ? 'application/wasm' : 'text/javascript', body: readFileSync(file) });
      }
      if (!['/api.asp', '/retry', '/delayed', '/merge', '/missing'].includes(url.pathname)) return route.fulfill({ status: 404, body: '' });
      if (request.method() === 'OPTIONS') return route.fulfill({ headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': 'GET, OPTIONS' } });
      calls.push({ path: url.pathname, query: Object.fromEntries(url.searchParams), header: request.headers()['x-period'], authorization: request.headers().authorization });
      if (url.pathname === '/retry' && fail) {
        fail = false;
        return route.abort('failed');
      }
      if (url.pathname === '/missing') return route.fulfill({ status: 404, contentType: 'application/xml', body: '<error/>' });
      const child = url.hostname === 'external.test' && !url.searchParams.has('next') ? '<!-- ?next=yes -->' : '';
      const body = url.pathname === '/merge' ? '<day count="3"><ticket id="1"/></day>' : '<model><day/>' + child + '</model>';
      return route.fulfill({ contentType: 'application/xml', headers: { 'Access-Control-Allow-Origin': '*' }, body });
    });
    await page.goto('http://xover.test/test.html#home');
    const result = await page.evaluate(async () => {
      await xover.ready;
      xover.manifest.server.request = '/api.asp';
      xover.manifest.settings['~.asp'] = { headers: { Authorization: 'Bearer unit-test' } };
      xover.manifest.sources['#month'] = { 'server:request': { FROM: 'monthly', '@date': 'default', '^X-Period': 'default' } };
      xover.manifest.sources['#other'] = { 'server:request': { FROM: 'other' } };
      const model = xover.sources['#month'];
      model.source.url.searchParams.set('tenant', 'abc');
      const root = model.appendChild(model.createElement('report'));
      const add = ref => root.appendChild(model.createComment(ref));
      const relative = add(' ?@date=20261101&^X-Period=day ');
      const other = add('#other?fecha=20261102');
      const external = add('https://external.test/api.asp?id=15&^X-Period=external');
      const subset = xml => {
        const f = xml.createDocumentFragment();
        f.append(...xml.documentElement.childNodes);
        return f;
      };
      const href = location.href, base = model.source.url.href;
      await Promise.all([xo.loadContinuation(relative, subset), xo.loadContinuation(relative, subset)]);
      await xo.loadContinuation(other);
      await xo.loadContinuation(external, subset);
      await xo.loadContinuation(root.lastChild);
      const retry = add('http://xover.test/retry');
      await xo.loadContinuation(retry).then(() => { throw Error('expected failure'); }, () => {});
      if (retry.parentNode !== root) throw Error('failed continuation removed its marker');
      await xo.loadContinuation(retry);
      const missing = add('http://xover.test/missing');
      const rejected = await xo.loadContinuation(missing).then(() => false, () => true);
      if (!rejected || missing.parentNode !== root) throw Error('HTTP failure consumed its marker');
      missing.remove();
      const stale = add('http://xover.test/delayed');
      const loading = xo.loadContinuation(stale);
      stale.remove();
      const aborted = await loading.then(() => false, error => error.name === 'AbortError');
      const day = root.firstElementChild;
      day.setAttribute('date', '20261101');
      const marker = day.appendChild(model.createComment('http://xover.test/merge'));
      const retained = day.appendChild(model.createElement('summary'));
      await xo.loadContinuation(marker, undefined, { merge: true });
      const merged = root.firstElementChild === day && day.lastChild === retained &&
        day.firstElementChild.localName === 'ticket' && day.getAttribute('date') === '20261101' && day.getAttribute('count') === '3';
      const ticket = xo.xml.createDocument('<row id="t" retained="yes"><payments><p type="old"/></payments><state/><!-- ?keep --><line id="A" keep="yes"/><items><i/></items></row>').documentElement;
      const originalLine = ticket.querySelector('line'), originalState = ticket.querySelector('state');
      const detail = xo.xml.createDocument('<row id="t" sum="13"><payments><p type="cash"/><p type="card"/></payments><items><i value="2"/><i value="3"/></items><line id="A" price="8"/><line id="B" price="5"/></row>').documentElement;
      xo.xml.combine(ticket, detail, { merge: true });
      const once = ticket.outerHTML;
      xo.xml.combine(ticket, detail, { merge: true });
      let conflict;
      try { xo.xml.combine(ticket, xo.xml.createDocument('<row id="other"/>').documentElement, { merge: true }); }
      catch (error) { conflict = error instanceof TypeError; }
      const snapshot = once === ticket.outerHTML && ticket.querySelectorAll('payments').length === 1 &&
        ticket.querySelectorAll('payments > p').length === 2 && ticket.querySelectorAll('items > i').length === 2 &&
        ticket.querySelectorAll('line').length === 2 && ticket.querySelector('line') === originalLine && originalLine.getAttribute('keep') === 'yes' &&
        ticket.querySelector('state') === originalState && ticket.getAttribute('retained') === 'yes' &&
        Array.from(ticket.childNodes).some(node => node instanceof Comment && node.data.trim() === '?keep') && conflict === true;
      return { navigation: [href, location.href], sourceUnchanged: model.source.url.href === base,
        nodes: Array.from(root.children, el => el.localName), aborted, merged, snapshot };
    });
    assert.equal(result.navigation[0], result.navigation[1]);
    assert.deepEqual(result, { navigation: [result.navigation[0], result.navigation[0]], sourceUnchanged: true, nodes: ['day', 'model', 'day', 'model', 'model'], aborted: true, merged: true, snapshot: true });
    assert.deepEqual(calls.slice(0, 4), [
      { path: '/api.asp', query: { FROM: 'monthly', '@date': '20261101', tenant: 'abc' }, header: 'day', authorization: 'Bearer unit-test' },
      { path: '/api.asp', query: { FROM: 'other', fecha: '20261102' }, header: undefined, authorization: 'Bearer unit-test' },
      { path: '/api.asp', query: { id: '15' }, header: 'external', authorization: undefined },
      { path: '/api.asp', query: { id: '15', next: 'yes' }, header: 'external', authorization: undefined }
    ]);
    assert.equal(calls.filter(call => call.path === '/retry').length, 2);
  } finally {
    await browser.close();
  }
});
