// 故障注入：记录当前反代行为，供排查线上偶发错误使用。
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMockEnv, ORIGIN } from './_env.js';

const worker = (await import('../src/index.js')).default;

async function setup(values) {
    const h = createMockEnv(values);
    const res = await worker.fetch(new Request(ORIGIN + '/flush-cache?pwd=771571215.'), h.env, h.ctx);
    assert.equal(res.status, 200);
    return h;
}

const request = (h, path = '/api') => worker.fetch(new Request(ORIGIN + path), h.env, h.ctx);

test('反代诊断：全局目标 KV 读取失败返回 503，恢复后可代理', async () => {
    const h = await setup({ PROXY_HOSTNAME: 'https://upstream.example.com' });
    const get = h.env.host.get;
    let fail = true;
    h.env.host.get = async key => {
        if (key === 'PROXY_HOSTNAME' && fail) throw new Error('injected KV failure');
        return get(key);
    };
    const originalFetch = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = async () => { calls++; return new Response('upstream'); };
    try {
        const failed = await request(h);
        assert.equal(failed.status, 503);
        assert.equal(calls, 0);
        fail = false;
        assert.equal(await (await request(h)).text(), 'upstream');
        assert.equal(calls, 1);
    } finally { globalThis.fetch = originalFetch; }
});

test('反代诊断：规则 KV 读取失败不会回退到全局目标', async () => {
    const h = await setup({ ROUTE_RULES: 'api: https://route.example.com', PROXY_HOSTNAME: 'https://fallback.example.com' });
    const get = h.env.host.get;
    h.env.host.get = async key => {
        if (key === 'ROUTE_RULES') throw new Error('injected KV failure');
        return get(key);
    };
    const originalFetch = globalThis.fetch;
    let target;
    globalThis.fetch = async url => { target = url; return new Response('ok'); };
    try {
        assert.equal((await request(h, '/api/item')).status, 503);
        assert.equal(target, undefined);
    } finally { globalThis.fetch = originalFetch; }
});

test('反代诊断：真实等待响应头超时并返回 502', async () => {
    const h = await setup({ PROXY_HOSTNAME: 'https://upstream.example.com' });
    h.env.PROXY_HEADER_TIMEOUT_MS = '100';
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (_url, opts) => new Promise((resolve, reject) => {
        opts.signal.addEventListener('abort', () => reject(new Error('injected abort')), { once: true });
    });
    try {
        const start = performance.now();
        const res = await request(h);
        assert.ok(performance.now() - start >= 90);
        assert.equal(res.status, 502);
        assert.match(await res.text(), /response-header timeout/);
    } finally { globalThis.fetch = originalFetch; }
});

 test('反代诊断：KV 重试成功与未配置可区分', async () => {
    const h = await setup({ PROXY_HOSTNAME: 'https://upstream.example.com' });
    const get = h.env.host.get;
    let calls = 0;
    h.env.host.get = async key => {
        if (key === 'PROXY_HOSTNAME' && ++calls === 1) throw new Error('transient');
        return get(key);
    };
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response('ok');
    try {
        assert.equal(await (await request(h)).text(), 'ok');
        assert.equal(calls, 2);
        const empty = await setup({});
        assert.equal((await request(empty)).status, 204);
    } finally { globalThis.fetch = originalFetch; }
});

test('反代诊断：响应头之后的流错误不能转为 502', async () => {
    const h = await setup({ PROXY_HOSTNAME: 'https://upstream.example.com' });
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(new ReadableStream({
        start(controller) { controller.error(new Error('injected stream reset')); }
    }));
    try {
        const res = await request(h);
        assert.equal(res.status, 200);
        await assert.rejects(res.text(), /injected stream reset/);
    } finally { globalThis.fetch = originalFetch; }
});

test('反代诊断：客户端取消响应会取消上游读取', async () => {
    const h = await setup({ PROXY_HOSTNAME: 'https://upstream.example.com' });
    const originalFetch = globalThis.fetch;
    let cancelled;
    const done = new Promise(resolve => { cancelled = resolve; });
    globalThis.fetch = async () => new Response(new ReadableStream({
        pull(controller) { controller.enqueue(new Uint8Array([1])); },
        cancel(reason) { cancelled(reason); }
    }));
    try {
        const res = await request(h);
        const reader = res.body.getReader();
        assert.equal((await reader.read()).value[0], 1);
        await reader.cancel('client disconnected');
        assert.equal(await done, 'client disconnected');
    } finally { globalThis.fetch = originalFetch; }
});
