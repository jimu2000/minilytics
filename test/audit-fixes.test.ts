import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import app from '../src/worker';

const MIGRATIONS = fs.readdirSync(path.join(__dirname, '../migrations')).sort();

function d1(db: DatabaseSync) {
  const exec = (sql: string, ...params: unknown[]) => {
    const stmt = db.prepare(sql);
    const result = stmt.all(...(params as never[]));
    return Array.isArray(result) ? result : [];
  };
  return {
    prepare(sql: string) {
      const bound: Record<string, unknown>[] = [];
      return {
        bind(...params: unknown[]) {
          bound.push(...(params as never[]));
          return this;
        },
        async all() {
          return { results: exec(sql, ...bound) };
        },
        async first() {
          return exec(sql, ...bound)[0] ?? null;
        },
        async run() {
          return { results: exec(sql, ...bound) };
        },
        _all() {
          return { results: exec(sql, ...bound) };
        },
      };
    },
    async batch(list: any[]) {
      return list.map((s) => s._all());
    },
    async exec(sql: string) {
      db.exec(sql);
      return { success: true };
    },
  };
}

function makeEnv() {
  const db = new DatabaseSync(':memory:');
  for (const f of MIGRATIONS) {
    db.exec(fs.readFileSync(path.join(__dirname, '../migrations', f), 'utf8'));
  }
  return {
    raw: db,
    env: {
      DB: d1(db),
      ASSETS: {} as Fetcher,
      ADMIN_PASSWORD: 'initial-password-123',
      SESSION_SECRET: 'test-session-secret-for-audit-fixes',
    },
  };
}

const CTX = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36';

async function call(env: any, method: string, url: string, body?: unknown, headers: Record<string, string> = {}) {
  return app.fetch(
    new Request(`https://iooc.eu.org${url}`, {
      method,
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '1.2.3.4', 'user-agent': UA, ...headers },
      body: body ? JSON.stringify(body) : undefined,
    }),
    env,
    CTX,
  );
}

async function login(env: any) {
  const res = await call(env, 'POST', '/api/auth/login', { password: 'initial-password-123' });
  expect(res.status).toBe(200);
  return res.headers.get('set-cookie')?.split(';')[0] ?? '';
}

// Same as call(), but over plain HTTP, like local development (npm run dev:api).
async function callHttp(env: any, method: string, url: string, body?: unknown, headers: Record<string, string> = {}) {
  return app.fetch(
    new Request(`http://localhost:8787${url}`, {
      method,
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '1.2.3.4', 'user-agent': UA, ...headers },
      body: body ? JSON.stringify(body) : undefined,
    }),
    env,
    CTX,
  );
}

function addSite(raw: DatabaseSync, id: string, strictOrigin: number) {
  raw
    .prepare('INSERT INTO sites (id, name, domain, timezone, currency, api_key, created_at, strict_origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(id, 'Example', 'example.com', 'UTC', 'USD', 'ml_' + id, Date.now(), strictOrigin);
}

async function event(env: any, siteId: string, vid: string, sid: string, extraHeaders: Record<string, string> = {}) {
  return call(
    env,
    'POST',
    '/api/event',
    { w: siteId, t: 'pageview', u: 'https://example.com/', vid, sid },
    extraHeaders,
  );
}

describe('audit fixes', () => {
  it('login sets a __Host- session cookie valid for 7 days', async () => {
    const { env } = makeEnv();
    const res = await call(env, 'POST', '/api/auth/login', { password: 'initial-password-123' });
    expect(res.status).toBe(200);
    const setCookie = res.headers.get('set-cookie') ?? '';
    expect(setCookie.startsWith('__Host-ml_auth=')).toBe(true);
    expect(setCookie).toContain('Max-Age=604800');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('Secure');
    expect(setCookie).toContain('SameSite=Lax');
    expect(setCookie).toContain('Path=/');
    expect(setCookie).not.toContain('Domain=');
  });

  it('login over plain HTTP sets a non-Secure ml_auth cookie that still signs in', async () => {
    const { env } = makeEnv();
    const res = await callHttp(env, 'POST', '/api/auth/login', { password: 'initial-password-123' });
    expect(res.status).toBe(200);
    const setCookie = res.headers.get('set-cookie') ?? '';
    expect(setCookie.startsWith('ml_auth=')).toBe(true);
    expect(setCookie).not.toContain('__Host-');
    expect(setCookie).not.toContain('Secure');
    expect(setCookie).toContain('Max-Age=604800');
    const cookie = setCookie.split(';')[0];
    const me = await callHttp(env, 'GET', '/api/auth/me', undefined, { cookie });
    expect((await me.json() as any).loggedIn).toBe(true);
  });

  it('logout clears both session cookie names', async () => {
    const { env } = makeEnv();
    const cookie = await login(env);
    const res = await call(env, 'POST', '/api/auth/logout', undefined, { cookie });
    expect(res.status).toBe(200);
    const setCookies: string[] = typeof (res.headers as any).getSetCookie === 'function'
      ? (res.headers as any).getSetCookie()
      : [res.headers.get('set-cookie') ?? ''];
    expect(setCookies.some((c) => c.startsWith('__Host-ml_auth='))).toBe(true);
    expect(setCookies.some((c) => c.startsWith('ml_auth='))).toBe(true);
    expect(setCookies.every((c) => c.includes('Max-Age=0'))).toBe(true);
  });

  it('change-password requires confirmPassword and matching values', async () => {
    const { env } = makeEnv();
    const cookie = await login(env);
    const headers = { cookie };
    const missing = await call(env, 'POST', '/api/auth/change-password', { currentPassword: 'initial-password-123', newPassword: 'new-password-4567' }, headers);
    expect(missing.status).toBe(400);
    const mismatch = await call(
      env,
      'POST',
      '/api/auth/change-password',
      { currentPassword: 'initial-password-123', newPassword: 'new-password-4567', confirmPassword: 'different-password' },
      headers,
    );
    expect(mismatch.status).toBe(400);
    // The correct call still works afterwards (the 400s must not lock the account).
    const ok = await call(
      env,
      'POST',
      '/api/auth/change-password',
      { currentPassword: 'initial-password-123', newPassword: 'new-password-4567', confirmPassword: 'new-password-4567' },
      headers,
    );
    expect(ok.status).toBe(200);
  });

  // 10 wrong attempts × the 500 ms delay = ~5 s, so this test needs a longer timeout.
  it('change-password locks out after 10 wrong current passwords', async () => {
    const { env } = makeEnv();
    const cookie = await login(env);
    const headers = { cookie };
    let last = 0;
    for (let i = 0; i < 11; i++) {
      const res = await call(
        env,
        'POST',
        '/api/auth/change-password',
        { currentPassword: 'wrong-password', newPassword: 'new-password-4567', confirmPassword: 'new-password-4567' },
        headers,
      );
      last = res.status;
    }
    expect(last).toBe(429);
  }, 15000);

  it('strict_origin rejects forged events and accepts same-domain origins', async () => {
    const { raw, env } = makeEnv();
    addSite(raw, 'siteopen01', 0);
    addSite(raw, 'sitestrict', 1);

    // Off (default): no Origin at all still records.
    const open = await event(env, 'siteopen01', 'visitor001', 'session001');
    expect(open.status).toBe(202);

    // On: a foreign Origin is rejected and writes nothing.
    const forged = await event(env, 'sitestrict', 'visitor002', 'session002', { origin: 'https://evil.com' });
    expect(forged.status).toBe(403);
    // On: no Origin/Referer at all is rejected too.
    const noOrigin = await event(env, 'sitestrict', 'visitor003', 'session003');
    expect(noOrigin.status).toBe(403);
    // On: the site's own Origin is accepted.
    const own = await event(env, 'sitestrict', 'visitor004', 'session004', { origin: 'https://example.com' });
    expect(own.status).toBe(202);
    // On: a subdomain Referer is accepted when there is no Origin.
    const sub = await event(env, 'sitestrict', 'visitor005', 'session005', { referer: 'https://app.example.com/pricing' });
    expect(sub.status).toBe(202);

    const sessions = raw.prepare('SELECT site_id FROM sessions ORDER BY site_id, id').all() as { site_id: string }[];
    expect(sessions.map((s) => s.site_id)).toEqual(['siteopen01', 'sitestrict', 'sitestrict']);
  });
});
