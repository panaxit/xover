const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');

const code = readFileSync(join(__dirname, '../xo.js'), 'utf8');
const Node = { ELEMENT_NODE: 1, ATTRIBUTE_NODE: 2, TEXT_NODE: 3, DOCUMENT_FRAGMENT_NODE: 11 };
class HTMLBodyElement {
  nodeType = Node.ELEMENT_NODE;
  scope = {};
  childNodes = [];
}
class HTMLTemplateElement {}
const instanceOf = { call: (value, constructor) => value instanceof constructor };
const xover = { references: {}, xml: { getMetaNodes: () => [] } };

for (const name of ['xover.references.scopeChanged', 'xover.xml.combine']) {
  const start = code.indexOf(name + ' = function');
  assert.notEqual(start, -1);
  const declaration = code.slice(start, code.indexOf('\n}', start) + 2);
  Function('xover', 'Node', 'instanceOf', 'HTMLTemplateElement', 'HTMLBodyElement', declaration)(
    xover, Node, instanceOf, HTMLTemplateElement, HTMLBodyElement
  );
}

for (const [kind, nodeType] of [['element', Node.ELEMENT_NODE], ['fragment', Node.DOCUMENT_FRAGMENT_NODE]]) {
  test(`a body source updates ${kind} content even when scopes differ`, () => {
    const target = {
      nodeType,
      scope: {},
      childNodes: [{ nodeType: Node.TEXT_NODE, data: '2025' }],
      replaceChildren(...children) { this.childNodes = children; },
      replaceWith() { assert.fail('The body wrapper replaced the target'); }
    };
    const body = new HTMLBodyElement();
    const text = { nodeType: Node.TEXT_NODE, data: 'Year: ' };
    const element = { nodeType: Node.ELEMENT_NODE, textContent: '2026' };
    body.childNodes = [text, element];

    assert.equal(xover.xml.combine(target, body), target);
    assert.deepEqual(target.childNodes, [text, element]);

    body.childNodes = [];
    assert.equal(xover.xml.combine(target, body), target);
    assert.deepEqual(target.childNodes, []);
  });
}
