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

test('member push subscription and payment notification encrypt the payload end to end', async () => {
  const subtle = globalThis.crypto.subtle;
  const { env, store } = makeEnv();
  const vapidKeys = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const vapidPub = Buffer.from(await subtle.exportKey('raw', vapidKeys.publicKey)).toString('base64url');
  const vapidJwk = await subtle.exportKey('jwk', vapidKeys.privateKey);
  env.VAPID_KEYS = JSON.stringify({ publicKey: vapidPub, privateJwk: vapidJwk });
  await register(env, '70000001', '1234', 'المالك');
  const created = await createJam(env, '70000001');
  const id = created.json.id;
  const share = JSON.parse(store.get(`jam:${id}`)).shares[0];
  assert.ok(share.memberToken);

  const ua = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const uaPub = Buffer.from(await subtle.exportKey('raw', ua.publicKey));
  const authSecret = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const subscription = {
    endpoint: 'https://push.example.test/send/abc',
    keys: { p256dh: uaPub.toString('base64url'), auth: authSecret.toString('base64url') },
  };

  const keyRes = await call(env, '/api/push/public-key');
  assert.equal(keyRes.status, 200);
  assert.equal(keyRes.json.publicKey, vapidPub);

  const badToken = await call(env, '/api/push/subscribe', { method: 'POST', body: { jamId: id, memberToken: 'wrong-token', subscription } });
  assert.equal(badToken.status, 403);
  const sub = await call(env, '/api/push/subscribe', { method: 'POST', body: { jamId: id, memberToken: share.memberToken, subscription } });
  assert.equal(sub.status, 201);

  const denied = await call(env, `/api/jamiyya/${id}/notify-member`, { method: 'POST', body: { shareId: share.id, body: 'x' } });
  assert.equal(denied.status, 403);

  let captured = null;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    captured = { url: String(url), opts };
    return new Response('', { status: 201 });
  };
  let sent;
  try {
    sent = await call(env, `/api/jamiyya/${id}/notify-member`, {
      method: 'POST',
      headers: ownerHeaders('70000001'),
      body: { shareId: share.id, title: 'جمعيتي — تم تسجيل دفعتك ✓', body: 'تم تسجيل دفعة $10' },
    });
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(sent.status, 200);
  assert.equal(sent.json.sent, true);
  assert.equal(captured.url, subscription.endpoint);
  const headers = captured.opts.headers;
  assert.equal(headers['Content-Encoding'], 'aes128gcm');

  const m = /^vapid t=([^,]+), k=(.+)$/.exec(headers.Authorization);
  assert.ok(m, 'VAPID authorization header');
  assert.equal(m[2], vapidPub);
  const [jh, ph, sig] = m[1].split('.');
  const jwtPayload = JSON.parse(Buffer.from(ph, 'base64url').toString('utf8'));
  assert.equal(jwtPayload.aud, 'https://push.example.test');
  const sigOk = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, vapidKeys.publicKey, Buffer.from(sig, 'base64url'), Buffer.from(`${jh}.${ph}`));
  assert.equal(sigOk, true);

  // Decrypt the aes128gcm body as the member's phone would
  const body = Buffer.from(captured.opts.body);
  const salt = body.subarray(0, 16);
  assert.equal(body[20], 65);
  const asPub = body.subarray(21, 21 + 65);
  const cipher = body.subarray(21 + 65);
  const asKey = await subtle.importKey('raw', asPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = Buffer.from(await subtle.deriveBits({ name: 'ECDH', public: asKey }, ua.privateKey, 256));
  const hmac = async (key, data) => {
    const k = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return Buffer.from(await subtle.sign('HMAC', k, data));
  };
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPub, asPub]);
  const prkKey = await hmac(authSecret, shared);
  const ikm = await hmac(prkKey, Buffer.concat([keyInfo, Buffer.from([1])]));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, Buffer.from('Content-Encoding: aes128gcm\0\x01'))).subarray(0, 16);
  const nonce = (await hmac(prk, Buffer.from('Content-Encoding: nonce\0\x01'))).subarray(0, 12);
  const aes = await subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['decrypt']);
  const plain = Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, aes, cipher));
  assert.equal(plain[plain.length - 1], 2);
  const payload = JSON.parse(plain.subarray(0, plain.length - 1).toString('utf8'));
  assert.equal(payload.title, 'جمعيتي — تم تسجيل دفعتك ✓');
  assert.ok(payload.data.url.includes('m=' + share.memberToken));

  // A member without a subscription gets sent:false
  store.delete(`push:${share.memberToken}`);
  const notSub = await call(env, `/api/jamiyya/${id}/notify-member`, {
    method: 'POST',
    headers: ownerHeaders('70000001'),
    body: { shareId: share.id, body: 'x' },
  });
  assert.equal(notSub.json.sent, false);
  assert.equal(notSub.json.reason, 'not_subscribed');
});

test('whish-claim records a pending payment for the right member only', async () => {
  const { env, store } = makeEnv();
  await register(env, '70000001', '1234', 'المالك');
  const created = await createJam(env, '70000001');
  const id = created.json.id;
  const jam = JSON.parse(store.get(`jam:${id}`));
  jam.whishNumber = '03123456';
  store.set(`jam:${id}`, JSON.stringify(jam));
  const share = jam.shares[0];

  const bad = await call(env, `/api/jamiyya/${id}/whish-claim`, { method: 'POST', body: { m: 'wrong', shareId: share.id, amount: 5 } });
  assert.equal(bad.status, 403);

  const ok = await call(env, `/api/jamiyya/${id}/whish-claim`, { method: 'POST', body: { m: share.memberToken, shareId: share.id, amount: 5 } });
  assert.equal(ok.status, 201);
  const saved = JSON.parse(store.get(`jam:${id}`));
  const pay = saved.payments[`0_${share.id}`];
  assert.equal(pay.paidAmount, 5);
  assert.equal(pay.logs[0].pending, true);
  assert.equal(ok.json.jamiyya.shares[0].memberToken, undefined);

  const dup = await call(env, `/api/jamiyya/${id}/whish-claim`, { method: 'POST', body: { m: share.memberToken, shareId: share.id, amount: 5 } });
  assert.equal(dup.status, 409);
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
