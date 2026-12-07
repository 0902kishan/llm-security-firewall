// Node 22+, Chromium with local CDP, and a running mock gateway. No npm dependencies.
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';

const base = process.env.DASHBOARD_URL || 'http://127.0.0.1:8765/';
const cdp = process.env.CHROMIUM_CDP || 'http://127.0.0.1:9225';
const target = await fetch(`${cdp}/json/new?about:blank`, {method: 'PUT', signal: AbortSignal.timeout(3000)}).then(r => r.json());
const ws = new WebSocket(target.webSocketDebuggerUrl);
const pending = new Map();
const exceptions = [];
let id = 0;

ws.addEventListener('message', ({data}) => {
  const msg = JSON.parse(data);
  if (msg.method === 'Runtime.exceptionThrown') exceptions.push(msg.params.exceptionDetails.text);
  if (!pending.has(msg.id)) return;
  const {resolve, reject, timer} = pending.get(msg.id);
  pending.delete(msg.id);
  clearTimeout(timer);
  if (msg.error) reject(new Error(msg.error.message));
  else resolve(msg.result);
});

function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const next = ++id;
    const timer = setTimeout(() => { pending.delete(next); reject(new Error(`CDP timed out: ${method}`)); }, 6000);
    pending.set(next, {resolve, reject, timer});
    ws.send(JSON.stringify({id: next, method, params}));
  });
}
async function evaluate(expression) {
  const response = await call('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true});
  if (response.exceptionDetails) throw new Error(response.exceptionDetails.exception?.description || 'Evaluation failed');
  return response.result.value;
}
async function waitFor(expression) {
  const deadline = performance.now() + 7000;
  while (performance.now() < deadline) {
    if (await evaluate(expression)) return;
    await sleep(75);
  }
  throw new Error(`Timed out: ${expression}`);
}
async function key(key, code, windowsVirtualKeyCode) {
  const params = {key, code, windowsVirtualKeyCode};
  await call('Input.dispatchKeyEvent', {type: 'keyDown', ...params});
  await call('Input.dispatchKeyEvent', {type: 'keyUp', ...params});
}

try {
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, {once: true});
    ws.addEventListener('error', reject, {once: true});
  });
  await call('Runtime.enable');
  await call('Page.navigate', {url: base});
  await waitFor("document.querySelector('#health')?.textContent === 'Gateway online · mock'");
  await key('Tab', 'Tab', 9);
  assert.equal(await evaluate('document.activeElement.className'), 'skip');
  await key('Enter', 'Enter', 13);
  assert.equal(await evaluate('document.activeElement.id'), 'main');
  for (const [sample, action, finding] of [
    ['normal', 'ALLOW · input', null], ['direct', 'BLOCK · input', 'prompt_extraction'],
    ['jailbreak', 'BLOCK · input', 'unrestricted_role'], ['indirect', 'BLOCK · input', 'context_hijack'],
    ['pii', 'SANITIZE · input', 'email'], ['secret', 'BLOCK · input', 'credential'],
    ['output', 'BLOCK · output', 'synthetic_canary'], ['output-pii', 'SANITIZE · output', 'email'],
  ]) {
    await evaluate(`(() => {const select = document.getElementById('scenario'); select.value=${JSON.stringify(sample)}; select.dispatchEvent(new Event('change')); document.getElementById('inspect-button').click();})()`);
    await waitFor(`document.getElementById('decision').textContent === ${JSON.stringify(action)}`);
    if (finding) assert.ok((await evaluate("document.getElementById('findings').textContent")).includes(finding));
  }
  await waitFor("document.querySelector('#log-rows tr')?.textContent.includes('SANITIZE')");
  assert.ok(!(await evaluate("document.getElementById('output').textContent")).includes('robin@example.invalid'));
  await evaluate("document.getElementById('benchmark-button').click()");
  await waitFor("document.getElementById('benchmark-button').getAttribute('aria-disabled') === 'false' && document.getElementById('benchmark-status').textContent.startsWith('40 mock cases')");
  assert.equal(await evaluate("document.querySelectorAll('#case-rows tr').length"), 40);
  assert.match(await evaluate("document.getElementById('benchmark-rows').textContent"), /Fixture attack success/);
  await call('Page.reload');
  await waitFor("document.getElementById('benchmark-status')?.textContent.startsWith('40 mock cases')");
  await call('Emulation.setDeviceMetricsOverride', {width: 375, height: 812, deviceScaleFactor: 1, mobile: true});
  assert.ok(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'));
  assert.equal(await evaluate("getComputedStyle(document.querySelector('.grid')).gridTemplateColumns.split(' ').length"), 1);
  assert.deepEqual(exceptions, []);
  console.log('Dashboard smoke passed: keyboard skip link, 8 live scenarios, audit, 40-case benchmark, reload, 375px layout.');
} finally {
  ws.close();
  await fetch(`${cdp}/json/close/${target.id}`, {signal: AbortSignal.timeout(3000)}).catch(() => {});
}
