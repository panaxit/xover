const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { runInNewContext } = require('node:vm');

const code = readFileSync(join(__dirname, '../xo.js'), 'utf8');

function setup() {
  const writes = [];
  const xover = {
    network: {}, Store: class {},
    storage: { setKey: (key, value) => writes.push([key, value]) },
    cryptography: { generateUUID: () => 'test-id' }
  };
  const window = { xover, event: undefined, StorageEvent: class {}, Attr: class {}, Node: class {} };
  window.window = window;
  for (const method of ['broadcast', 'createResponse']) {
    const start = code.indexOf(`Object.defineProperty(xover.network, '${method}',`);
    assert.notEqual(start, -1);
    runInNewContext(code.slice(start, code.indexOf('\n});', start) + 4), window);
  }
  return { window, writes, network: xover.network };
}

test('broadcast writes and clears a response outside a DOM event', () => {
  const { network, writes } = setup();
  const response = network.createResponse('1', 'test', 0);
  network.broadcast(response);
  assert.deepEqual(writes, [['rpc:json', response], ['rpc:json', undefined]]);
});

test('broadcast suppresses storage echoes but allows a direct error reply', () => {
  const { window, network, writes } = setup();
  const storageEvent = new window.StorageEvent();
  window.event = { srcEvent: storageEvent };
  network.broadcast(network.createResponse('1', 'test', 0));
  assert.equal(writes.length, 0);

  window.event = storageEvent;
  const error = network.createResponse('1', 'failed');
  network.broadcast(error);
  assert.deepEqual(writes, [['rpc:json', error], ['rpc:json', undefined]]);
});
