import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';

const ORIGIN = 'https://abdullahjaber1452003-maker.github.io';

function makeEnv(extra = {}) {
  const store = new Map();
  const kv = {
    async get(k) { return store.has(k) ? store.get(k) : null; },
    async put(k, v) { store.set(k, v); },
    async delete(k) { store.delete(k); },
    async list(opts = {}) {
      const keys = [...store.keys()]
        .filter(k => !opts.prefix || k.startsWith(opts.prefix))
        .map(name => ({ name }));
      return { keys, list_complete: true };
    },
  };
  return { store, env: { JAMIYYA_KV: kv, SUPER_ADMIN_PHONES: '70000001', ...extra } };
}

function req(path, { method = 'GET', headers = {}, body } = {}) {
  return new Request('https://api.example.com' + path, {
    method,
    headers: { Origin: ORIGIN, 'Content-Type': 'application/json', ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
}

async function call(env, path, opts) {
  const res = await worker.fetch(req(path, opts), env);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json };
}

async function register(env, phone, pin = '1234', name = 'مستخدم') {
  const r = await call(env, '/api/auth/register', { method: 'POST', body: { phone, pin, name } });
  assert.equal(r.status, 201);
  return r;
}

function ownerHeaders(phone, pin = '1234') {
  return { 'X-Owner-Phone': phone, 'X-Owner-Pin': pin };
}

async function createJam(env, phone, pin = '1234') {
  return call(env, '/api/jamiyya', {
    method: 'POST',
    headers: ownerHeaders(phone, pin),
    body: {
      name: 'جمعية اختبار',
      shareAmount: 10,
      currency: '$',
      adminPin: pin,
      shares: [{ id: 's1', name: 'عضو أول', phone: '70111222', ratio: 1, turnIndex: 0 }],
    },
  });
}

test('register, create jamiyya, and public view hides secrets', async () => {
  const { env } = makeEnv();
  await register(env, '70000001', '1234', 'المالك');
  const created = await createJam(env, '70000001');
  assert.equal(created.status, 201);
  const id = created.json.id;

  const pub = await call(env, `/api/jamiyya/${id}`);
  assert.equal(pub.status, 200);
  assert.equal(pub.json.jamiyya.isMemberOnly, true);
  assert.equal('ownerPhone' in pub.json.jamiyya, false);
  assert.equal('adminPinHash' in pub.json.jamiyya, false);
  assert.equal('memberToken' in pub.json.jamiyya.shares[0], false);
});

test('admin change requires the correct pin', async () => {
  const { env } = makeEnv();
  await register(env, '70000001');
  const created = await createJam(env, '70000001');
  const id = created.json.id;

  const bad = await call(env, `/api/jamiyya/${id}/admin-auth`, { method: 'POST', body: { adminPin: '9999' } });
  assert.equal(bad.status, 403);
  const good = await call(env, `/api/jamiyya/${id}/admin-auth`, { method: 'POST', body: { adminPin: '1234' } });
  assert.equal(good.status, 200);
  assert.equal('adminPinHash' in good.json.jamiyya, false);
});

test('super admin delete-code removes an unused code and refuses others', async () => {
  const { env } = makeEnv();
  await register(env, '70000001', '1234', 'المالك');
  await register(env, '70000002', '1234', 'عادي');

  const gen = await call(env, '/api/superadmin/generate-code', { method: 'POST', headers: ownerHeaders('70000001'), body: { days: 30 } });
  assert.equal(gen.status, 201);
  const code = gen.json.code;

  const denied = await call(env, '/api/superadmin/delete-code', { method: 'POST', headers: ownerHeaders('70000002'), body: { code } });
  assert.equal(denied.status, 403);

  const del = await call(env, '/api/superadmin/delete-code', { method: 'POST', headers: ownerHeaders('70000001'), body: { code } });
  assert.equal(del.status, 200);
  assert.equal(del.json.recentCodes.some(c => c.code === code), false);
});

test('scheduled backup saves all data and restore brings a deleted jamiyya back', async () => {
  const { env, store } = makeEnv();
  await register(env, '70000001', '1234', 'المالك');
  const created = await createJam(env, '70000001');
  const id = created.json.id;

  let done = null;
  await worker.scheduled({}, env, { waitUntil: p => { done = p; } });
  if (done) await done;

  const backupKey = [...store.keys()].find(k => k.startsWith('backup:'));
  assert.ok(backupKey, 'backup key must exist');
  const snapshot = JSON.parse(store.get(backupKey));
  assert.ok(snapshot.entries[`jam:${id}`]);

  store.delete(`jam:${id}`);
  const restored = await call(env, '/api/superadmin/restore-backup', {
    method: 'POST',
    headers: ownerHeaders('70000001'),
    body: { key: backupKey },
  });
  assert.equal(restored.status, 200);
  assert.ok(restored.json.restored > 0);
  assert.ok(store.has(`jam:${id}`));

  const listed = await call(env, '/api/superadmin/backups', { headers: ownerHeaders('70000001') });
  assert.equal(listed.status, 200);
  assert.ok(listed.json.backups.some(b => b.key === backupKey));

  const badKey = await call(env, '/api/superadmin/restore-backup', {
    method: 'POST',
    headers: ownerHeaders('70000001'),
    body: { key: 'owner:70000001' },
  });
  assert.equal(badKey.status, 400);
});

test('client errors are stored and only the super admin can read them', async () => {
  const { env } = makeEnv();
  await register(env, '70000001', '1234', 'المالك');
  await register(env, '70000002', '1234', 'عادي');

  const empty = await call(env, '/api/client-error', { method: 'POST', body: { message: '' } });
  assert.equal(empty.status, 400);

  const sent = await call(env, '/api/client-error', {
    method: 'POST',
    body: { message: 'TypeError: boom', source: 'index.html', line: 42, page: '/jamiyya/' },
  });
  assert.equal(sent.status, 201);
  assert.equal(sent.json.ok, true);

  const denied = await call(env, '/api/superadmin/errors', { headers: ownerHeaders('70000002') });
  assert.equal(denied.status, 403);

  const listed = await call(env, '/api/superadmin/errors', { headers: ownerHeaders('70000001') });
  assert.equal(listed.status, 200);
  assert.equal(listed.json.errors.length, 1);
  assert.equal(listed.json.errors[0].message, 'TypeError: boom');
  assert.equal(listed.json.errors[0].line, 42);
});

test('trial plan has a limit on the number of jamiyyas', async () => {
  const { env } = makeEnv();
  await register(env, '70000002', '1234', 'عضو تجربة');
  assert.equal((await createJam(env, '70000002')).status, 201);
  assert.equal((await createJam(env, '70000002')).status, 201);
  const third = await createJam(env, '70000002');
  assert.equal(third.status, 403);
  assert.equal(third.json.code, 'PLAN_LIMIT_REACHED');
});
