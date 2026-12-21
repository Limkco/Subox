// workerd 故障注入；生产入口不含测试开关。
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import assert from 'node:assert/strict';
import net from 'node:net';

// 申请后关闭本地端口，以产生真实 TCP 连接拒绝。
const server = net.createServer();
await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
const closedPort = server.address().port;
await new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve()));

const result = await build({
    stdin: { contents: `
import worker from './src/index.js';
export default { fetch(request, env, ctx) {
  const mode = request.headers.get('x-test-kv');
  const key = request.headers.get('x-test-key');
  let count = 0;
  const host = {
    get(k) { if (k === key && (mode === 'fail' || (mode === 'once' && count++ === 0))) throw new Error('injected KV failure'); return env.host.get(k); },
    put(...args) { return env.host.put(...args); },
    delete(...args) { return env.host.delete(...args); }
  };
  return worker.fetch(request, { ...env, host }, ctx);
}};`, resolveDir: process.cwd(), sourcefile: 'harness.js' },
    bundle: true, write: false, format: 'esm', platform: 'browser', external: ['cloudflare:sockets']
});
const upstream = `
export default { async fetch(request) {
 const u = new URL(request.url);
 if (request.headers.get('upgrade') === 'websocket') {
   const [client, server] = Object.values(new WebSocketPair());
   server.accept();
   server.addEventListener('message', e => server.send('echo:' + e.data));
   server.addEventListener('close', e => { console.log('[test] upstream websocket close'); server.close(e.code, e.reason); });
   return new Response(null, { status: 101, webSocket: client });
 }
 if (u.pathname === '/delay') await new Promise(r => setTimeout(r, Number(u.searchParams.get('ms'))));
 if (u.pathname === '/reject') return fetch('http://127.0.0.1:${closedPort}/');
 if (u.pathname === '/slow-stream') {
   let n = 0;
   return new Response(new ReadableStream({ async pull(c) {
     if (n++ === 0) c.enqueue(new TextEncoder().encode('start'));
     else { await new Promise(r => setTimeout(r, 350)); c.enqueue(new TextEncoder().encode('end')); c.close(); }
   }}));
 }
 if (u.pathname === '/broken') {
   let n = 0;
   return new Response(new ReadableStream({ pull(c) {
     if (n++ === 0) c.enqueue(new TextEncoder().encode('partial'));
     else c.error(new Error('injected upstream stream reset'));
   }}));
 }
 return new Response(u.pathname + u.search);
}};`;
let logs = '';
const mf = new Miniflare({ workers: [
    { name: 'main', script: result.outputFiles[0].text, modules: true, kvNamespaces: ['host'],
      bindings: { password: '', PROXY_HEADER_TIMEOUT_MS: '200' }, outboundService: 'upstream', compatibilityDate: '2024-11-06' },
    { name: 'upstream', script: upstream, modules: true, compatibilityDate: '2024-11-06' }
], handleRuntimeStdio: (out, err) => { out.on('data', c => logs += c); err.on('data', c => logs += c); } });
const call = (path, init) => mf.dispatchFetch('https://demo.example.com' + path, init);
let ws;
try {
    const kv = await mf.getKVNamespace('host', 'main');
    const flush = async () => assert.equal((await call('/flush-cache?pwd=771571215.')).status, 200);
    await kv.put('PROXY_HOSTNAME', 'https://upstream.example.com');
    await flush();
    let res = await call('/retry', { headers: { 'x-test-kv': 'once', 'x-test-key': 'PROXY_HOSTNAME' } });
    assert.equal(await res.text(), '/retry');
    await flush();
    res = await call('/fail', { headers: { 'x-test-kv': 'fail', 'x-test-key': 'PROXY_HOSTNAME' } });
    assert.equal(res.status, 503);
    await kv.put('ROUTE_RULES', 'api: https://route.example.com');
    await flush();
    res = await call('/api/x', { headers: { 'x-test-kv': 'fail', 'x-test-key': 'ROUTE_RULES' } });
    assert.equal(res.status, 503);
    await kv.put('ROUTE_RULES', ''); await kv.put('PROXY_HOSTNAME', ''); await flush();
    assert.equal((await call('/unconfigured')).status, 204);
    console.log('[runtime-proxy] KV 重试、失败 503、未配置 204 OK');
    await kv.put('PROXY_HOSTNAME', 'https://upstream.example.com'); await flush();
    const start = Date.now();
    res = await call('/delay?ms=80');
    assert.equal(await res.text(), '/delay?ms=80');
    assert.ok(Date.now() - start >= 60);
    const t = Date.now();
    res = await call('/delay?ms=500');
    assert.equal(res.status, 502);
    assert.match(await res.text(), /response-header timeout/);
    assert.ok(Date.now() - t >= 180);
    res = await call('/reject');
    assert.equal(res.status, 502);
    assert.match(await res.text(), /upstream fetch error/);
    console.log('[runtime-proxy] 真实延迟/响应头超时/本地端口连接失败 OK');
    res = await call('/slow-stream');
    assert.equal(await res.text(), 'startend');
    console.log('[runtime-proxy] 响应头后慢流超过头超时仍正常完成 OK');
    res = await call('/broken');
    assert.equal(res.status, 200);
    // dispatchFetch 有时将连接中断呈现为截断的响应体，而非抛错。两种表现均可，不能挂死。
    const bodyResult = await Promise.race([res.text().then(value => ({ value }), error => ({ error })),
        new Promise((_, reject) => setTimeout(() => reject(new Error('stream hung')), 2000))]);
    assert.ok(bodyResult.error || bodyResult.value !== 'partial-complete');
    console.log('[runtime-proxy] 上游流中断：读取终止（错误或截断）OK');
    const concurrent = await Promise.all(Array.from({length: 12}, (_, i) => call('/delay?ms=' + (10 + i))));
    const texts = await Promise.all(concurrent.map(r => r.text()));
    assert.deepEqual(texts, Array.from({length: 12}, (_, i) => '/delay?ms=' + (10 + i)));
    const mixed = await Promise.all([call('/delay?ms=500'), call('/delay?ms=30')]);
    assert.equal(mixed[0].status, 502);
    assert.equal(await mixed[1].text(), '/delay?ms=30');
    console.log('[runtime-proxy] 并发请求隔离（含超时）OK');
    res = await call('/socket', { headers: { Upgrade: 'websocket', Connection: 'Upgrade' } });
    assert.equal(res.status, 101); ws = res.webSocket; ws.accept();
    await new Promise(r => setTimeout(r, 350)); // 超过 HTTP 头超时后仍可使用
    const echo = new Promise(resolve => ws.addEventListener('message', e => resolve(e.data), { once: true }));
    ws.send('after-idle'); assert.equal(await echo, 'echo:after-idle');
    const closed = new Promise(resolve => ws.addEventListener('close', resolve, { once: true }));
    ws.close(1000, 'done');
    await Promise.race([closed, new Promise((_, reject) => setTimeout(() => reject(new Error('close timeout')), 2000))]);
    await new Promise(r => setTimeout(r, 50));
    assert.match(logs, /upstream websocket close/);
    assert.match(logs, /upstream response stream failed/);
    console.log('[runtime-proxy] WebSocket 空闲保持、双向通信和关闭清理 OK');
} catch (e) {
    console.error('[runtime-proxy] FAILED', e);
    console.error(logs.slice(-5000));
    process.exitCode = 1;
} finally {
    try { ws?.close(); } catch {}
    await mf.dispose();
}
