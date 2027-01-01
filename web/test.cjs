// What web/app.js does in awkward moments, with stand-ins for the browser.
// Run from the repository root: node --test web/test.cjs
const { readFileSync } = require('node:fs');
const assert = require('node:assert/strict');
const { test } = require('node:test');
const vm = require('node:vm');

const source = readFileSync('web/app.js', 'utf8')
  .replace(/^import .*$/m, '')
  .replace(/main\(\);\s*$/, '');

function page(more = {}) {
  const sockets = [];
  const members = [];
  const fields = {};
  const element = () => ({
    value: '', disabled: false, hidden: false, classList: { toggle() {} },
    focus() {}, remove() {}, append() {}, setAttribute() {}, scrollIntoView() {},
    addEventListener(what, fn) { this['on' + what] = fn; },
  });
  const field = (id) => (fields[id] ??= element());
  class WebMember {
    constructor() {
      members.push(this);
      this.queue = [];
      this.ended = false;
      this.sent = [];
    }
    receive() { this.queue.push({ ev: 'error', msg: 'join denied' }); }
    outgoing() { return new Uint8Array(); }
    events() { return JSON.stringify(this.queue.splice(0)); }
    bulk_pending() { return false; }
    send_file(name, _, asIs) { this.sent.push([name, asIs]); return asIs; }
    closed() { this.ended = true; }
  }
  class WebSocket {
    static OPEN = 1;
    constructor() {
      sockets.push(this);
      this.readyState = 0;
      this.bufferedAmount = 0;
    }
    open() {
      this.readyState = 1;
      this.onopen();
    }
    close() { this.readyState = 2; }
  }
  const made = [];
  const context = vm.createContext({
    document: {
      getElementById: field,
      createElement: () => (made.push(element()), made.at(-1)),
    },
    location: { hash: '#cx1:test', protocol: 'https:', host: 'local', pathname: '/' },
    history: { replaceState() {} },
    TextDecoder, WebMember, WebSocket, ...more,
  });
  vm.runInContext(source, context);
  return { sockets, members, field, made, run: (code) => vm.runInContext(code, context) };
}

test('the late end of a refused join leaves the next one alone', () => {
  const { sockets, members, field, run } = page();
  field('join-btn').disabled = true;
  run("connect('first', '')");
  sockets[0].open();
  sockets[0].onmessage({ data: new ArrayBuffer(0) });
  assert.equal(field('join-btn').disabled, false);
  run("connect('retry', '')");
  sockets[1].open();
  sockets[0].onclose();
  assert.equal(members[1].ended, false);
});

test('a message that goes while being edited takes the edit along', () => {
  const { field, run } = page();
  run("shown.set(42, { li: { remove() {} } }); setDraft('edit', { id: 42, text: 'old text' })");
  assert.equal(field('msg').value, 'old text');
  run("handle({ ev: 'line_gone', id: 42 })");
  assert.equal(field('msg').value, '');
  assert.equal(run('editing'), 0);
});

test('an answer to a message that goes is kept', () => {
  const { field, run } = page();
  run("shown.set(42, { li: { remove() {} } }); setDraft('reply', { id: 42, text: 'x', from: 'bob' })");
  field('msg').value = 'my reply';
  run("handle({ ev: 'line_gone', id: 42 })");
  assert.equal(field('msg').value, 'my reply');
  assert.equal(run('replyTo'), 0);
});

test('a photo that may say where it was made is only sent if they say so', () => {
  const { members, made, run } = page();
  run("connect('a', ''); shareFile('cat.heic', new Uint8Array(1))");
  assert.deepEqual(members[0].sent, [['cat.heic', false]]);
  made.find((e) => e.textContent === 'Send anyway').onclick();
  assert.deepEqual(members[0].sent, [['cat.heic', false], ['cat.heic', true]]);
});

test('the microphone is let go when the audio fails to start', async () => {
  let stopped = 0;
  let closed = 0;
  const { run } = page({
    window: { isSecureContext: true },
    navigator: {
      mediaDevices: { getUserMedia: async () => ({ getTracks: () => [{ stop() { stopped++; } }] }) },
    },
    AudioEncoder: { isConfigSupported: async () => ({ supported: true }) },
    AudioDecoder: class {},
    AudioContext: class {
      audioWorklet = { addModule: async () => { throw Error('no module'); } };
      async close() { closed++; }
    },
  });
  await assert.rejects(run('startAudio()'), /no module/);
  assert.deepEqual([stopped, closed], [1, 1]);
});
