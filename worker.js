/**
 * جمعيتي — Cloudflare Worker + KV Backend (v5.1 — Security Hardened + Dedicated Admin Overview & Subscription Controls)
 *
 * KV Binding required: JAMIYYA_KV
 * Environment Variable / Secret required for Super Admin:
 *   SUPER_ADMIN_PHONES = "79117048,96179117048,07917048"
 * Optional Environment Variable:
 *   ALLOWED_ORIGINS = "abdullahjaber1452003-maker.github.io"
 */

const TRIAL_DAYS = 30;
const ALLOWED_CURRENCIES = ['$', 'ل.ل', '€', 'د.إ', 'ر.س'];
const DEFAULT_USD_RATE = 90000;
const PBKDF2_ITERATIONS = 100000;
const BACKUP_PREFIX = 'backup:';
const BACKUP_KEEP_DAYS = 14;
const MAX_TRIAL_JAMIYYAS = 2;
const MAX_PRO_JAMIYYAS = 20;

function getCorsHeaders(request, env) {
  const origin = (request && request.headers && request.headers.get('Origin')) || '';
  let isAllowed = false;
  if (origin) {
    try {
      const originUrl = new URL(origin);
      const host = originUrl.hostname.toLowerCase();
      const extraHosts = String((env && env.ALLOWED_ORIGINS) || '')
        .split(',')
        .map(s => s.trim().toLowerCase())
        .filter(Boolean);
      isAllowed =
        (originUrl.protocol === 'https:' && host === 'abdullahjaber1452003-maker.github.io') ||
        (originUrl.protocol === 'http:' && (host === 'localhost' || host === '127.0.0.1')) ||
        extraHosts.includes(host);
    } catch (e) {
      isAllowed = false;
    }
  }

  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-Admin-Pin, X-Owner-Phone, X-Owner-Pin',
    'Vary': 'Origin',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  };
  if (isAllowed && origin) {
    headers['Access-Control-Allow-Origin'] = origin;
  }
  return headers;
}

function jsonResponse(request, env, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...getCorsHeaders(request, env),
    },
  });
}

function normalizePhone(phone) {
  return String(phone || '').replace(/[^\d]/g, '');
}

// Match last 8 digits so 70123456, 070123456, and 96170123456 all map to the same member key
function phoneLookupKey(phone) {
  const digits = normalizePhone(phone);
  if (digits.length < 6) return '';
  return digits.length > 8 ? digits.slice(-8) : digits;
}

function getSuperAdminPhones(env) {
  const raw = String((env && env.SUPER_ADMIN_PHONES) || '');
  return raw
    .split(',')
    .map(p => normalizePhone(p))
    .filter(Boolean);
}

function isSuperAdminPhone(phone, env) {
  const list = getSuperAdminPhones(env);
  if (list.length === 0) return false;
  const norm = normalizePhone(phone);
  const key = phoneLookupKey(phone);
  if (!norm && !key) return false;
  return list.includes(norm) || (key && list.some(p => phoneLookupKey(p) === key));
}

function getClientIp(request) {
  return request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || 'unknown';
}

// KV-backed simple rate limiting
async function checkRateLimit(env, action, identifier, limit, windowSec) {
  try {
    const cleanId = String(identifier || 'anon').replace(/[^a-zA-Z0-9._:-]/g, '').slice(0, 64);
    const key = `rl:${action}:${cleanId}`;
    const raw = await env.JAMIYYA_KV.get(key);
    const now = Date.now();
    let entry = raw ? JSON.parse(raw) : null;
    if (!entry || now > entry.resetAt) {
      entry = { count: 1, resetAt: now + windowSec * 1000 };
    } else {
      entry.count += 1;
    }
    const ttl = Math.max(60, Math.ceil((entry.resetAt - now) / 1000));
    await env.JAMIYYA_KV.put(key, JSON.stringify(entry), { expirationTtl: ttl });
    return { allowed: entry.count <= limit, retryAfter: ttl };
  } catch (e) {
    return { allowed: true, retryAfter: 0 };
  }
}

function getSubscriptionStatus(owner, env) {
  if (!owner) {
    return { plan: 'guest', billingCycle: 'guest', isPro: true, isSuperAdmin: false, daysLeft: TRIAL_DAYS, expiresAt: null };
  }
  const superAdmin = isSuperAdminPhone(owner.phone, env);
  if (superAdmin || owner.lifetimePro) {
    return {
      plan: 'lifetime_pro',
      billingCycle: 'lifetime_pro',
      isPro: true,
      isSuperAdmin: superAdmin,
      daysLeft: 9999,
      expiresAt: null,
    };
  }
  const now = Date.now();
  const proMs = owner.proUntil ? new Date(owner.proUntil).getTime() : 0;
  if (proMs > now) {
    const daysLeft = Math.max(1, Math.ceil((proMs - now) / 86400000));
    const billingCycle = owner.billingCycle || (daysLeft > 60 ? 'yearly' : 'monthly');
    return {
      plan: 'pro',
      billingCycle,
      isPro: true,
      isSuperAdmin: false,
      daysLeft,
      expiresAt: owner.proUntil,
    };
  }
  const createdMs = owner.createdAt ? new Date(owner.createdAt).getTime() : now;
  const trialIso = owner.trialEndsAt || new Date(createdMs + TRIAL_DAYS * 86400000).toISOString();
  const trialMs = new Date(trialIso).getTime();
  if (trialMs > now) {
    return {
      plan: 'trial',
      billingCycle: 'trial',
      isPro: true,
      isSuperAdmin: false,
      daysLeft: Math.max(1, Math.ceil((trialMs - now) / 86400000)),
      expiresAt: trialIso,
    };
  }
  return {
    plan: 'expired',
    billingCycle: 'expired',
    isPro: false,
    isSuperAdmin: false,
    daysLeft: 0,
    expiresAt: owner.proUntil || trialIso,
  };
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex) {
  const clean = String(hex || '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function timingSafeEqualStr(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

async function legacyHashPin(salt, pin) {
  const data = new TextEncoder().encode(`jamiyya_v2:${salt}:${pin}`);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(hashBuffer);
}

async function hashPinPbkdf2(pin, saltBytes) {
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(pin || '')),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return `pbkdf2:${bytesToHex(salt)}:${bytesToHex(derived)}`;
}

async function verifyStoredPinHash(storedHash, legacySalt, pin) {
  if (!storedHash || !pin) return { ok: false, needsUpgrade: false };
  if (String(storedHash).startsWith('pbkdf2:')) {
    const parts = String(storedHash).split(':');
    if (parts.length !== 3) return { ok: false, needsUpgrade: false };
    const saltBytes = hexToBytes(parts[1]);
    const computed = await hashPinPbkdf2(pin, saltBytes);
    return { ok: timingSafeEqualStr(computed, storedHash), needsUpgrade: false };
  }
  const computedLegacy = await legacyHashPin(legacySalt, pin);
  const ok = timingSafeEqualStr(computedLegacy, storedHash);
  return { ok, needsUpgrade: ok };
}

function generateId() {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
  let out = 'jam_';
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  for (let i = 0; i < bytes.length; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

function generateMemberToken() {
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function ensureShareTokens(newShares, oldShares) {
  const oldById = new Map((oldShares || []).map(s => [s.id, s]));
  return (Array.isArray(newShares) ? newShares : []).slice(0, 100).map(s => {
    const prev = oldById.get(s.id);
    const token =
      (s.memberToken && String(s.memberToken).trim()) ||
      (prev && prev.memberToken) ||
      generateMemberToken();
    return {
      ...s,
      memberToken: token,
    };
  });
}

function sanitizeUsdRate(val, fallback = DEFAULT_USD_RATE) {
  const num = Number(val);
  if (!Number.isFinite(num) || num < 1000 || num > 5000000) return fallback;
  return Math.round(num);
}

function sanitizeCurrency(val, fallback = '$') {
  const cur = String(val || '').trim();
  return ALLOWED_CURRENCIES.includes(cur) ? cur : fallback;
}

function generateActivationCode() {
  const chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let p1 = '';
  let p2 = '';
  for (let i = 0; i < 4; i++) p1 += chars[bytes[i] % chars.length];
  for (let i = 4; i < 8; i++) p2 += chars[bytes[i] % chars.length];
  return `JAM-${p1}-${p2}`;
}

function sanitizeForMember(jam, viewerToken) {
  const vt = String(viewerToken || '').trim();
  let viewerShareId = null;
  let viewerShareName = null;

  const cleanShares = (jam.shares || []).map(s => {
    if (vt && s.memberToken && timingSafeEqualStr(vt, s.memberToken)) {
      viewerShareId = s.id;
      viewerShareName = s.name;
    }
    return {
      id: s.id,
      name: s.name,
      ratio: s.ratio,
      turnIndex: s.turnIndex,
      payPlan: s.payPlan || 'monthly',
    };
  });

  return {
    id: jam.id,
    name: jam.name,
    shareAmount: jam.shareAmount,
    currency: jam.currency,
    usdRate: sanitizeUsdRate(jam.usdRate, DEFAULT_USD_RATE),
    startMonth: jam.startMonth,
    activeMonthIndex: jam.activeMonthIndex || 0,
    isPublic: Boolean(jam.isPublic),
    openSeats: Number(jam.openSeats || 0),
    organizerName: jam.organizerName || '',
    organizerPhone: jam.organizerPhone || '',
    whishNumber: String(jam.whishNumber || '').replace(/[^0-9+]/g, '').slice(0, 20),
    shares: cleanShares,
    payments: jam.payments || {},
    payouts: jam.payouts || {},
    notifications: (jam.notifications || []).slice(0, 30),
    swapRequests: (jam.swapRequests || []).map(r => ({
      id: r.id,
      requesterName: r.requesterName,
      fromMonth: r.fromMonth,
      toMonth: r.toMonth,
      note: r.note,
      status: r.status,
      createdAt: r.createdAt,
    })),
    updatedAt: jam.updatedAt || null,
    isMemberOnly: true,
    viewerShareId,
    viewerShareName,
  };
}

function stripSecrets(jam) {
  const { adminPin, adminPinHash, ...clean } = jam;
  return {
    ...clean,
    usdRate: sanitizeUsdRate(clean.usdRate, DEFAULT_USD_RATE),
    isMemberOnly: false,
  };
}

async function syncPublicJamiyyaIndex(env, jam) {
  try {
    const raw = await env.JAMIYYA_KV.get('public_jamiyyas_idx');
    const list = raw ? JSON.parse(raw) : [];
    const filtered = list.filter(item => item.id !== jam.id);
    if (jam.isPublic && Number(jam.openSeats || 0) > 0) {
      const totalShares = (jam.shares || []).reduce((a, s) => a + Number(s.ratio || 1), 0);
      filtered.unshift({
        id: jam.id,
        name: jam.name,
        shareAmount: jam.shareAmount,
        currency: jam.currency,
        pot: Math.round(totalShares * Number(jam.shareAmount || 0) * 100) / 100,
        openSeats: Number(jam.openSeats || 0),
        organizerName: jam.organizerName || '',
        organizerPhone: jam.organizerPhone || '',
        updatedAt: jam.updatedAt || new Date().toISOString(),
      });
    }
    await env.JAMIYYA_KV.put('public_jamiyyas_idx', JSON.stringify(filtered.slice(0, 40)));
  } catch (e) {}
}

async function removeFromPublicIndex(env, jamId) {
  try {
    const raw = await env.JAMIYYA_KV.get('public_jamiyyas_idx');
    if (!raw) return;
    const list = JSON.parse(raw).filter(item => item.id !== jamId);
    await env.JAMIYYA_KV.put('public_jamiyyas_idx', JSON.stringify(list));
  } catch (e) {}
}

async function syncMemberPhoneIndex(env, jamId, oldShares, newShares) {
  const oldKeys = new Set((oldShares || []).map(s => phoneLookupKey(s.phone)).filter(Boolean));
  const newKeys = new Set((newShares || []).map(s => phoneLookupKey(s.phone)).filter(Boolean));

  for (const key of newKeys) {
    const raw = await env.JAMIYYA_KV.get(`member_idx:${key}`);
    const list = raw ? JSON.parse(raw) : [];
    if (!list.includes(jamId)) {
      list.unshift(jamId);
      await env.JAMIYYA_KV.put(`member_idx:${key}`, JSON.stringify(list.slice(0, 50)));
    }
  }
  for (const key of oldKeys) {
    if (!newKeys.has(key)) {
      const raw = await env.JAMIYYA_KV.get(`member_idx:${key}`);
      if (raw) {
        const list = JSON.parse(raw).filter(id => id !== jamId);
        await env.JAMIYYA_KV.put(`member_idx:${key}`, JSON.stringify(list));
      }
    }
  }
}

async function fetchJoinedJamiyyasForPhone(env, phone, excludeIds) {
  const key = phoneLookupKey(phone);
  if (!key) return [];
  const raw = await env.JAMIYYA_KV.get(`member_idx:${key}`);
  if (!raw) return [];
  const ids = JSON.parse(raw);
  const excludeSet = new Set(excludeIds || []);
  const joined = [];
  for (const jId of ids) {
    if (excludeSet.has(jId)) continue;
    const rawJam = await env.JAMIYYA_KV.get(`jam:${jId}`);
    if (rawJam) {
      const parsed = JSON.parse(rawJam);
      const matchedShare = (parsed.shares || []).find(s => phoneLookupKey(s.phone) === key);
      joined.push(sanitizeForMember(parsed, matchedShare ? matchedShare.memberToken : ''));
    }
  }
  return joined;
}

async function verifyOwnerHeaders(request, env) {
  const phone = normalizePhone(request.headers.get('X-Owner-Phone'));
  const pin = String(request.headers.get('X-Owner-Pin') || '').trim();
  if (!phone || !pin) return null;
  const raw = await env.JAMIYYA_KV.get(`owner:${phone}`);
  if (!raw) return null;
  const owner = JSON.parse(raw);
  const check = await verifyStoredPinHash(owner.pinHash, phone, pin);
  if (!check.ok) return null;
  if (check.needsUpgrade) {
    owner.pinHash = await hashPinPbkdf2(pin);
    await env.JAMIYYA_KV.put(`owner:${phone}`, JSON.stringify(owner));
  }
  return owner;
}

async function verifyRecordAdminPin(env, record, pin) {
  const cleanPin = String(pin || '').trim();
  if (!cleanPin) return false;
  if (record.adminPinHash) {
    const check = await verifyStoredPinHash(record.adminPinHash, record.id, cleanPin);
    return check.ok;
  }
  if (record.adminPin && timingSafeEqualStr(cleanPin, record.adminPin)) {
    record.adminPinHash = await hashPinPbkdf2(cleanPin);
    delete record.adminPin;
    await env.JAMIYYA_KV.put(`jam:${record.id}`, JSON.stringify(record));
    return true;
  }
  return false;
}

async function authorizeAdminAndCheckPlan(request, env, record) {
  const owner = await verifyOwnerHeaders(request, env);
  if (owner && (owner.phone === record.ownerPhone || (owner.jamiyyaIds || []).includes(record.id))) {
    const sub = getSubscriptionStatus(owner, env);
    if (!sub.isPro) {
      return { ok: false, status: 402, error: 'انتهت الفترة التجريبية أو الاشتراك. يرجى تجديد باقة Pro للمتابعة.', code: 'SUBSCRIPTION_EXPIRED' };
    }
    return { ok: true, owner };
  }
  const headerPin = String(request.headers.get('X-Admin-Pin') || '').trim();
  if (headerPin && await verifyRecordAdminPin(env, record, headerPin)) {
    if (record.ownerPhone) {
      const rawOwner = await env.JAMIYYA_KV.get(`owner:${record.ownerPhone}`);
      if (rawOwner) {
        const recOwner = JSON.parse(rawOwner);
        if (!getSubscriptionStatus(recOwner, env).isPro) {
          return { ok: false, status: 402, error: 'انتهت الفترة التجريبية أو الاشتراك. يرجى تجديد باقة Pro للمتابعة.', code: 'SUBSCRIPTION_EXPIRED' };
        }
      }
    }
    return { ok: true, owner: null };
  }
  return { ok: false, status: 403, error: 'غير مصرح — يرجى تسجيل الدخول كمدير.' };
}

// ---------- Web Push (VAPID + aes128gcm, RFC 8291/8292) ----------
function b64urlEncode(bytes) {
  let bin = '';
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function b64urlDecode(str) {
  const clean = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean + '='.repeat((4 - (clean.length % 4)) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes() {
  const parts = Array.from(arguments).map(p => (p instanceof Uint8Array ? p : new Uint8Array(p)));
  const total = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function getVapidConfig(env) {
  try {
    const parsed = JSON.parse((env && env.VAPID_KEYS) || '');
    if (parsed && parsed.publicKey && parsed.privateJwk) return parsed;
  } catch (e) {}
  return null;
}

async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes));
}

async function createVapidJwt(env, audience) {
  const cfg = getVapidConfig(env);
  if (!cfg) return null;
  const enc = new TextEncoder();
  const header = b64urlEncode(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payload = b64urlEncode(enc.encode(JSON.stringify({
    aud: audience,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: 'mailto:abdullahjaber1452003@gmail.com',
  })));
  const unsigned = `${header}.${payload}`;
  const key = await crypto.subtle.importKey('jwk', cfg.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(unsigned));
  return { jwt: `${unsigned}.${b64urlEncode(sig)}`, publicKey: cfg.publicKey };
}

async function encryptWebPushPayload(subscription, plaintext) {
  const uaPublic = b64urlDecode(subscription.keys.p256dh);
  const authSecret = b64urlDecode(subscription.keys.auth);
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const enc = new TextEncoder();
  const keyInfo = concatBytes(enc.encode('WebPush: info'), new Uint8Array([0]), uaPublic, asPublic);
  const prkKey = await hmacSha256(authSecret, shared);
  const ikm = await hmacSha256(prkKey, concatBytes(keyInfo, new Uint8Array([1])));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmacSha256(salt, ikm);
  const cekInfo = concatBytes(enc.encode('Content-Encoding: aes128gcm'), new Uint8Array([0, 1]));
  const nonceInfo = concatBytes(enc.encode('Content-Encoding: nonce'), new Uint8Array([0, 1]));
  const cek = (await hmacSha256(prk, cekInfo)).slice(0, 16);
  const nonce = (await hmacSha256(prk, nonceInfo)).slice(0, 12);
  const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const padded = concatBytes(enc.encode(plaintext), new Uint8Array([2]));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, aesKey, padded));
  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return concatBytes(salt, rs, new Uint8Array([asPublic.length]), asPublic, cipher);
}

async function sendWebPush(env, subscription, payloadObj) {
  const cfg = getVapidConfig(env);
  if (!cfg || !subscription || !subscription.endpoint) return { ok: false, reason: 'no_config' };
  let endpointUrl;
  try { endpointUrl = new URL(subscription.endpoint); } catch (e) { return { ok: false, reason: 'bad_endpoint' }; }
  if (endpointUrl.protocol !== 'https:') return { ok: false, reason: 'bad_endpoint' };
  const vapid = await createVapidJwt(env, endpointUrl.origin);
  if (!vapid) return { ok: false, reason: 'no_config' };
  const body = await encryptWebPushPayload(subscription, JSON.stringify(payloadObj));
  try {
    const res = await fetch(subscription.endpoint, {
      method: 'POST',
      headers: {
        'TTL': '86400',
        'Urgency': 'high',
        'Authorization': `vapid t=${vapid.jwt}, k=${vapid.publicKey}`,
        'Content-Encoding': 'aes128gcm',
        'Content-Type': 'application/octet-stream',
      },
      body,
    });
    if (res.status === 404 || res.status === 410) return { ok: false, gone: true, status: res.status };
    return { ok: res.ok || res.status === 201 || res.status === 202, status: res.status };
  } catch (e) {
    return { ok: false, reason: 'network_error' };
  }
}

async function createKvBackup(env, opts) {
  const manual = Boolean(opts && opts.manual);
  const entries = {};
  let count = 0;
  let cursor = undefined;
  do {
    const listed = await env.JAMIYYA_KV.list(cursor ? { cursor } : {});
    for (const keyObj of (listed.keys || [])) {
      const name = keyObj.name;
      if (name.startsWith(BACKUP_PREFIX) || name.startsWith('rl:') || name.startsWith('errlog:')) continue;
      const val = await env.JAMIYYA_KV.get(name);
      if (val !== null && val !== undefined) {
        entries[name] = val;
        count++;
      }
    }
    cursor = listed.list_complete ? null : listed.cursor;
  } while (cursor);
  const iso = new Date().toISOString();
  const key = BACKUP_PREFIX + iso.slice(0, 10);
  await env.JAMIYYA_KV.put(key, JSON.stringify({ createdAt: iso, manual, count, entries }), {
    expirationTtl: BACKUP_KEEP_DAYS * 86400,
  });
  return { key, createdAt: iso, count, manual };
}

async function listKvBackups(env) {
  const listed = await env.JAMIYYA_KV.list({ prefix: BACKUP_PREFIX, limit: 1000 });
  return (listed.keys || []).map(k => ({ key: k.name })).sort((a, b) => b.key.localeCompare(a.key));
}

async function listClientErrors(env, limit = 100) {
  const listed = await env.JAMIYYA_KV.list({ prefix: 'errlog:', limit: 1000 });
  const keys = (listed.keys || []).map(k => k.name).sort((a, b) => b.localeCompare(a)).slice(0, 14);
  const errors = [];
  for (const key of keys) {
    const raw = await env.JAMIYYA_KV.get(key);
    if (!raw) continue;
    try {
      const list = JSON.parse(raw);
      if (Array.isArray(list)) errors.push(...list);
    } catch (e) {}
  }
  errors.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
  return errors.slice(0, limit);
}

async function restoreKvBackup(env, key) {
  const raw = await env.JAMIYYA_KV.get(key);
  if (!raw) return null;
  const snap = JSON.parse(raw);
  const entries = snap && typeof snap.entries === 'object' ? snap.entries : {};
  let restored = 0;
  for (const name of Object.keys(entries)) {
    if (name.startsWith(BACKUP_PREFIX)) continue;
    await env.JAMIYYA_KV.put(name, entries[name]);
    restored++;
  }
  return { restored, backupCreatedAt: snap.createdAt || null };
}

export default {
  async scheduled(event, env, ctx) {
    const run = createKvBackup(env, { manual: false });
    if (ctx && ctx.waitUntil) ctx.waitUntil(run);
    await run;
  },

  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: getCorsHeaders(request, env) });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '');

    if (!env.JAMIYYA_KV) {
      return jsonResponse(request, env, { error: 'KV binding JAMIYYA_KV is not configured.' }, 500);
    }

    try {
      // 0. Public Suggested Jam'iyyas Carousel (GET /api/public-jamiyyas)
      if (path === '/api/public-jamiyyas' && request.method === 'GET') {
        const raw = await env.JAMIYYA_KV.get('public_jamiyyas_idx');
        const list = raw ? JSON.parse(raw) : [];
        return jsonResponse(request, env, { jamiyyas: list });
      }

      // 0a. Client Error Report (POST /api/client-error)
      if (path === '/api/client-error' && request.method === 'POST') {
        const rl = await checkRateLimit(env, 'client-error', getClientIp(request), 30, 60);
        if (!rl.allowed) {
          return jsonResponse(request, env, { ok: false }, 429);
        }
        const body = await request.json().catch(() => ({}));
        const message = String(body.message || '').trim().slice(0, 300);
        if (!message) {
          return jsonResponse(request, env, { ok: false, error: 'message required' }, 400);
        }
        const entry = {
          id: 'err_' + Date.now() + '_' + Math.floor(Math.random() * 1000),
          message,
          source: String(body.source || '').slice(0, 200),
          line: Number(body.line) || 0,
          stack: String(body.stack || '').slice(0, 600),
          page: String(body.page || '').slice(0, 200),
          ua: String(body.ua || request.headers.get('User-Agent') || '').slice(0, 200),
          createdAt: new Date().toISOString(),
        };
        const key = `errlog:${entry.createdAt.slice(0, 10)}`;
        const rawLog = await env.JAMIYYA_KV.get(key);
        let list = [];
        try { const parsed = rawLog ? JSON.parse(rawLog) : []; list = Array.isArray(parsed) ? parsed : []; } catch (e) { list = []; }
        list.unshift(entry);
        await env.JAMIYYA_KV.put(key, JSON.stringify(list.slice(0, 100)), { expirationTtl: 14 * 86400 });
        return jsonResponse(request, env, { ok: true }, 201);
      }

      // 0b. Web Push: public VAPID key (GET /api/push/public-key)
      if (path === '/api/push/public-key' && request.method === 'GET') {
        const cfg = getVapidConfig(env);
        if (!cfg) {
          return jsonResponse(request, env, { error: 'Push notifications are not configured.' }, 503);
        }
        return jsonResponse(request, env, { publicKey: cfg.publicKey });
      }

      // 0c. Web Push: save a member device subscription (POST /api/push/subscribe)
      if (path === '/api/push/subscribe' && request.method === 'POST') {
        const rl = await checkRateLimit(env, 'push-sub', getClientIp(request), 30, 300);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'محاولات كثيرة. حاول لاحقاً.' }, 429);
        }
        const body = await request.json().catch(() => ({}));
        const jamId = String(body.jamId || '').trim();
        const memberToken = String(body.memberToken || '').trim();
        const sub = body.subscription || {};
        const endpoint = String(sub.endpoint || '').trim();
        const p256dh = String((sub.keys && sub.keys.p256dh) || '').trim();
        const auth = String((sub.keys && sub.keys.auth) || '').trim();
        if (!/^[a-zA-Z0-9_-]{4,40}$/.test(jamId) || !memberToken || !/^https:\/\//.test(endpoint) || endpoint.length > 600) {
          return jsonResponse(request, env, { error: 'بيانات الاشتراك غير صالحة.' }, 400);
        }
        let p256dhBytes, authBytes;
        try {
          p256dhBytes = b64urlDecode(p256dh);
          authBytes = b64urlDecode(auth);
        } catch (e) {
          return jsonResponse(request, env, { error: 'مفاتيح الاشتراك غير صالحة.' }, 400);
        }
        if (p256dhBytes.length !== 65 || authBytes.length !== 16) {
          return jsonResponse(request, env, { error: 'مفاتيح الاشتراك غير صالحة.' }, 400);
        }
        const rawJam = await env.JAMIYYA_KV.get(`jam:${jamId}`);
        if (!rawJam) {
          return jsonResponse(request, env, { error: 'الجمعية غير موجودة.' }, 404);
        }
        const record = JSON.parse(rawJam);
        const share = (record.shares || []).find(s => s.memberToken && timingSafeEqualStr(memberToken, s.memberToken));
        if (!share) {
          return jsonResponse(request, env, { error: 'الرابط غير صالح.' }, 403);
        }
        await env.JAMIYYA_KV.put(`push:${share.memberToken}`, JSON.stringify({
          endpoint,
          keys: { p256dh, auth },
          jamId,
          shareId: share.id,
          shareName: share.name,
          createdAt: new Date().toISOString(),
        }));
        return jsonResponse(request, env, { ok: true, message: 'تم تفعيل الإشعارات على هذا الجهاز ✓' }, 201);
      }

      // 1. Register Account (POST /api/auth/register)
      if (path === '/api/auth/register' && request.method === 'POST') {
        const rl = await checkRateLimit(env, 'register', getClientIp(request), 10, 300);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'محاولات كثيرة. يرجى الانتظار قليلاً والمحاولة مجدداً.' }, 429);
        }

        const body = await request.json();
        const phone = normalizePhone(body.phone);
        const pin = String(body.pin || '').trim();
        const name = String(body.name || '').trim().slice(0, 60) || 'مستخدم جمعيتي';

        if (phone.length < 6 || phone.length > 15) {
          return jsonResponse(request, env, { error: 'يرجى إدخال رقم هاتف صحيح.' }, 400);
        }
        if (pin.length < 4 || pin.length > 32) {
          return jsonResponse(request, env, { error: 'الرمز السري يجب أن يكون 4 أرقام أو أحرف على الأقل.' }, 400);
        }

        const existing = await env.JAMIYYA_KV.get(`owner:${phone}`);
        if (existing) {
          return jsonResponse(request, env, { error: 'هذا الرقم مسجل مسبقاً — اختر «تسجيل الدخول».' }, 409);
        }

        const pinHash = await hashPinPbkdf2(pin);
        const now = new Date();
        const trialEndsAt = new Date(now.getTime() + TRIAL_DAYS * 86400000).toISOString();
        const ownerRecord = {
          phone,
          name,
          pinHash,
          jamiyyaIds: [],
          lifetimePro: isSuperAdminPhone(phone, env),
          trialEndsAt,
          proUntil: null,
          billingCycle: 'trial',
          createdAt: now.toISOString(),
        };

        await env.JAMIYYA_KV.put(`owner:${phone}`, JSON.stringify(ownerRecord));
        const joinedJamiyyas = await fetchJoinedJamiyyasForPhone(env, phone, []);
        return jsonResponse(request, env, {
          owner: { phone, name },
          subscription: getSubscriptionStatus(ownerRecord, env),
          jamiyyas: [],
          joinedJamiyyas,
        }, 201);
      }

      // 2. Login Account (POST /api/auth/login)
      if (path === '/api/auth/login' && request.method === 'POST') {
        const body = await request.json();
        const phone = normalizePhone(body.phone);
        const pin = String(body.pin || '').trim();

        const rl = await checkRateLimit(env, 'login', `${getClientIp(request)}:${phone}`, 12, 300);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'تم تجاوز عدد المحاولات المسموحة. يرجى الانتظار 5 دقائق.' }, 429);
        }

        if (phone.length < 6 || !pin) {
          return jsonResponse(request, env, { error: 'يرجى إدخال رقم الهاتف والرمز السري.' }, 400);
        }

        const rawOwner = await env.JAMIYYA_KV.get(`owner:${phone}`);
        if (!rawOwner) {
          return jsonResponse(request, env, { error: 'لا يوجد حساب بهذا الرقم — أنشئ حساباً جديداً أولاً.' }, 404);
        }

        const owner = JSON.parse(rawOwner);
        const check = await verifyStoredPinHash(owner.pinHash, phone, pin);
        if (!check.ok) {
          return jsonResponse(request, env, { error: 'الرمز السري غير صحيح.' }, 403);
        }
        if (check.needsUpgrade) {
          owner.pinHash = await hashPinPbkdf2(pin);
        }

        const jamiyyas = [];
        const validIds = [];
        for (const jId of (owner.jamiyyaIds || [])) {
          const rawJam = await env.JAMIYYA_KV.get(`jam:${jId}`);
          if (rawJam) {
            const parsedJam = JSON.parse(rawJam);
            const ensured = ensureShareTokens(parsedJam.shares, parsedJam.shares);
            const changed = ensured.some((s, idx) => !parsedJam.shares[idx] || !parsedJam.shares[idx].memberToken);
            if (changed) {
              parsedJam.shares = ensured;
              await env.JAMIYYA_KV.put(`jam:${jId}`, JSON.stringify(parsedJam));
            }
            jamiyyas.push(stripSecrets(parsedJam));
            validIds.push(jId);
          }
        }

        if (validIds.length !== (owner.jamiyyaIds || []).length || check.needsUpgrade) {
          owner.jamiyyaIds = validIds;
          await env.JAMIYYA_KV.put(`owner:${phone}`, JSON.stringify(owner));
        }

        const joinedJamiyyas = await fetchJoinedJamiyyasForPhone(env, phone, validIds);

        return jsonResponse(request, env, {
          owner: { phone: owner.phone, name: owner.name },
          subscription: getSubscriptionStatus(owner, env),
          jamiyyas,
          joinedJamiyyas,
        });
      }

      // 3. Redeem Pro Activation Code
      if (path === '/api/auth/redeem-code' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner) {
          return jsonResponse(request, env, { error: 'يرجى تسجيل الدخول بحسابك أولاً لتفعيل الكود.' }, 401);
        }
        const rl = await checkRateLimit(env, 'redeem', owner.phone, 8, 300);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'محاولات كثيرة. يرجى الانتظار قليلاً.' }, 429);
        }
        const body = await request.json();
        const code = String(body.code || '').trim().toUpperCase();
        if (!code) {
          return jsonResponse(request, env, { error: 'يرجى إدخال كود التفعيل.' }, 400);
        }

        const rawCode = await env.JAMIYYA_KV.get(`code:${code}`);
        if (!rawCode) {
          return jsonResponse(request, env, { error: 'كود التفعيل غير صحيح.' }, 404);
        }
        const codeObj = JSON.parse(rawCode);
        if (codeObj.used) {
          return jsonResponse(request, env, { error: 'هذا الكود مستخدم مسبقاً.' }, 409);
        }

        const days = Number(codeObj.days) || 30;
        const now = Date.now();
        const baseMs = Math.max(
          now,
          owner.proUntil ? new Date(owner.proUntil).getTime() : 0,
          owner.trialEndsAt ? new Date(owner.trialEndsAt).getTime() : 0
        );
        owner.proUntil = new Date(baseMs + days * 86400000).toISOString();
        owner.billingCycle = days >= 300 ? 'yearly' : 'monthly';
        codeObj.used = true;
        codeObj.usedBy = owner.phone;
        codeObj.usedAt = new Date().toISOString();

        await env.JAMIYYA_KV.put(`code:${code}`, JSON.stringify(codeObj));
        await env.JAMIYYA_KV.put(`owner:${owner.phone}`, JSON.stringify(owner));

        const rawLog = await env.JAMIYYA_KV.get('superadmin:codes_log');
        if (rawLog) {
          const log = JSON.parse(rawLog).map(item =>
            item.code === code ? { ...item, used: true, usedBy: owner.phone, usedAt: codeObj.usedAt } : item
          );
          await env.JAMIYYA_KV.put('superadmin:codes_log', JSON.stringify(log));
        }

        return jsonResponse(request, env, {
          message: `تم تفعيل باقة Pro بنجاح لمدة ${days} يوماً!`,
          subscription: getSubscriptionStatus(owner, env),
        });
      }

      // 4. Super Admin: Generate Activation Code
      if (path === '/api/superadmin/generate-code' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        const body = await request.json().catch(() => ({}));
        const days = Math.max(1, Math.min(3650, Number(body.days) || 30));
        const note = String(body.note || '').trim().slice(0, 80);
        const code = generateActivationCode();
        const record = {
          code,
          days,
          note,
          used: false,
          usedBy: null,
          usedAt: null,
          createdAt: new Date().toISOString(),
        };

        await env.JAMIYYA_KV.put(`code:${code}`, JSON.stringify(record));
        const rawLog = await env.JAMIYYA_KV.get('superadmin:codes_log');
        const log = rawLog ? JSON.parse(rawLog) : [];
        const updatedLog = [record, ...log].slice(0, 40);
        await env.JAMIYYA_KV.put('superadmin:codes_log', JSON.stringify(updatedLog));

        return jsonResponse(request, env, { code, days, recentCodes: updatedLog }, 201);
      }

      // 5. Super Admin: List Recent Codes
      if (path === '/api/superadmin/codes' && request.method === 'GET') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        const rawLog = await env.JAMIYYA_KV.get('superadmin:codes_log');
        return jsonResponse(request, env, { recentCodes: rawLog ? JSON.parse(rawLog) : [] });
      }

      // 5a. Super Admin: Delete Unused Activation Code
      if (path === '/api/superadmin/delete-code' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        const body = await request.json().catch(() => ({}));
        const code = String(body.code || '').trim().toUpperCase();
        if (!code) {
          return jsonResponse(request, env, { error: 'الكود غير صالح.' }, 400);
        }
        const rawCode = await env.JAMIYYA_KV.get(`code:${code}`);
        if (!rawCode) {
          return jsonResponse(request, env, { error: 'الكود غير موجود.' }, 404);
        }
        const codeObj = JSON.parse(rawCode);
        if (codeObj.used) {
          return jsonResponse(request, env, { error: 'لا يمكن حذف كود مستخدم.' }, 400);
        }
        await env.JAMIYYA_KV.delete(`code:${code}`);
        const rawLog = await env.JAMIYYA_KV.get('superadmin:codes_log');
        const log = rawLog ? JSON.parse(rawLog) : [];
        const updatedLog = log.filter(item => item.code !== code);
        await env.JAMIYYA_KV.put('superadmin:codes_log', JSON.stringify(updatedLog));
        return jsonResponse(request, env, { message: 'تم حذف الكود ✓', recentCodes: updatedLog });
      }

      // 5b. Super Admin: Full Overview (Users + Stats + Codes)
      if (path === '/api/superadmin/overview' && request.method === 'GET') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }

        const listed = await env.JAMIYYA_KV.list({ prefix: 'owner:', limit: 1000 });
        const users = [];
        let yearlyUsers = 0;
        let monthlyUsers = 0;
        let trialUsers = 0;
        let expiredUsers = 0;
        let totalJamiyyas = 0;

        for (const keyObj of (listed.keys || [])) {
          const raw = await env.JAMIYYA_KV.get(keyObj.name);
          if (!raw) continue;
          const u = JSON.parse(raw);
          const sub = getSubscriptionStatus(u, env);
          if (sub.plan === 'pro') {
            if (sub.billingCycle === 'yearly') yearlyUsers++;
            else monthlyUsers++;
          } else if (sub.plan === 'trial') {
            trialUsers++;
          } else if (sub.plan === 'expired') {
            expiredUsers++;
          }
          const jamCount = Array.isArray(u.jamiyyaIds) ? u.jamiyyaIds.length : 0;
          totalJamiyyas += jamCount;
          users.push({
            phone: u.phone,
            name: u.name || 'مستخدم',
            createdAt: u.createdAt || null,
            jamiyyaCount: jamCount,
            subscription: sub,
          });
        }

        users.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
        const rawLog = await env.JAMIYYA_KV.get('superadmin:codes_log');
        const recentCodes = rawLog ? JSON.parse(rawLog) : [];

        return jsonResponse(request, env, {
          stats: {
            totalUsers: users.length,
            yearlyUsers,
            monthlyUsers,
            trialUsers,
            expiredUsers,
            totalJamiyyas,
          },
          users,
          recentCodes,
        });
      }

      // 5c. Super Admin: Update Any User Subscription (Yearly / Monthly / Exact Date / Lifetime / Expire)
      if (path === '/api/superadmin/set-subscription' && request.method === 'POST') {
        const adminOwner = await verifyOwnerHeaders(request, env);
        if (!adminOwner || !isSuperAdminPhone(adminOwner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }

        const body = await request.json();
        const targetPhone = normalizePhone(body.phone);
        const action = String(body.action || '').trim();
        if (targetPhone.length < 6) {
          return jsonResponse(request, env, { error: 'رقم الهاتف غير صالح.' }, 400);
        }

        const rawTarget = await env.JAMIYYA_KV.get(`owner:${targetPhone}`);
        if (!rawTarget) {
          return jsonResponse(request, env, { error: 'الحساب غير موجود.' }, 404);
        }

        const target = JSON.parse(rawTarget);
        const now = Date.now();
        const currentProMs = target.proUntil ? new Date(target.proUntil).getTime() : 0;
        const baseMs = Math.max(now, currentProMs);
        let msg = 'تم تحديث الاشتراك بنجاح.';

        if (action === 'activate_year') {
          target.proUntil = new Date(baseMs + 365 * 86400000).toISOString();
          target.billingCycle = 'yearly';
          target.lifetimePro = false;
          msg = 'تم تفعيل / تمديد اشتراك سنة كاملة (365 يوم) ✓';
        } else if (action === 'activate_month') {
          target.proUntil = new Date(baseMs + 30 * 86400000).toISOString();
          target.billingCycle = 'monthly';
          target.lifetimePro = false;
          msg = 'تم تفعيل / تجديد اشتراك شهر (30 يوم) ✓';
        } else if (action === 'set_date') {
          const dt = new Date(body.expiresAt);
          if (Number.isNaN(dt.getTime())) {
            return jsonResponse(request, env, { error: 'تاريخ غير صالح.' }, 400);
          }
          target.proUntil = dt.toISOString();
          target.billingCycle = body.billingCycle === 'yearly' ? 'yearly' : 'monthly';
          target.lifetimePro = false;
          msg = `تم ضبط تاريخ الانتهاء على ${target.proUntil.slice(0, 10)} ✓`;
        } else if (action === 'reset_trial') {
          target.trialEndsAt = new Date(now + TRIAL_DAYS * 86400000).toISOString();
          target.proUntil = null;
          target.billingCycle = 'trial';
          target.lifetimePro = false;
          msg = `تمت إعادة فترة تجربة ${TRIAL_DAYS} يوماً ✓`;
        } else if (action === 'expire') {
          const pastIso = new Date(now - 86400000).toISOString();
          target.proUntil = pastIso;
          target.trialEndsAt = pastIso;
          target.billingCycle = 'expired';
          target.lifetimePro = false;
          msg = 'تم إنهاء الاشتراك فوراً.';
        } else if (action === 'set_lifetime') {
          target.lifetimePro = true;
          target.billingCycle = 'lifetime_pro';
          msg = 'تم تفعيل باقة Pro الدائمة ✓';
        } else if (action === 'revoke_lifetime') {
          target.lifetimePro = false;
          target.billingCycle = 'monthly';
          msg = 'تم إلغاء Pro الدائم.';
        } else {
          return jsonResponse(request, env, { error: 'عملية غير معروفة.' }, 400);
        }

        await env.JAMIYYA_KV.put(`owner:${targetPhone}`, JSON.stringify(target));
        return jsonResponse(request, env, {
          message: msg,
          subscription: getSubscriptionStatus(target, env),
        });
      }

      // 5d. Super Admin: Cloud Backups (manual now / list / restore)
      if (path === '/api/superadmin/backup-now' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        const info = await createKvBackup(env, { manual: true });
        return jsonResponse(request, env, { message: 'تم إنشاء النسخة الاحتياطية السحابية ✓', backup: info }, 201);
      }

      if (path === '/api/superadmin/backups' && request.method === 'GET') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        return jsonResponse(request, env, { backups: await listKvBackups(env) });
      }

      if (path === '/api/superadmin/restore-backup' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        const body = await request.json().catch(() => ({}));
        const key = String(body.key || '').trim();
        if (!key.startsWith(BACKUP_PREFIX) || key.includes('/') || key.length > 64) {
          return jsonResponse(request, env, { error: 'اسم النسخة غير صالح.' }, 400);
        }
        const result = await restoreKvBackup(env, key);
        if (!result) {
          return jsonResponse(request, env, { error: 'النسخة الاحتياطية غير موجودة.' }, 404);
        }
        return jsonResponse(request, env, {
          message: `تمت استعادة ${result.restored} عنصر من النسخة الاحتياطية ✓`,
          restored: result.restored,
          backupCreatedAt: result.backupCreatedAt,
        });
      }

      // 5e. Super Admin: Recent Client Errors
      if (path === '/api/superadmin/errors' && request.method === 'GET') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone, env)) {
          return jsonResponse(request, env, { error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        return jsonResponse(request, env, { errors: await listClientErrors(env, 100) });
      }

      // 6. Create new Jam'iyya
      if (path === '/api/jamiyya' && request.method === 'POST') {
        const body = await request.json();
        const owner = await verifyOwnerHeaders(request, env);
        if (owner && !getSubscriptionStatus(owner, env).isPro) {
          return jsonResponse(request, env, {
            error: 'انتهت الفترة التجريبية أو الاشتراك. يرجى تجديد باقة Pro لإنشاء جمعية جديدة.',
            code: 'SUBSCRIPTION_EXPIRED',
          }, 402);
        }
        if (owner) {
          const sub = getSubscriptionStatus(owner, env);
          const maxJ = (sub.isSuperAdmin || sub.plan === 'lifetime_pro') ? MAX_PRO_JAMIYYAS : (sub.plan === 'trial' ? MAX_TRIAL_JAMIYYAS : MAX_PRO_JAMIYYAS);
          if ((owner.jamiyyaIds || []).length >= maxJ) {
            return jsonResponse(request, env, {
              error: `وصلت للحد الأقصى (${maxJ} جمعيات) المتاح لباقتك الحالية. جدّد باقة Pro لعدد أكبر.`,
              code: 'PLAN_LIMIT_REACHED',
              limit: maxJ,
            }, 403);
          }
        }
        const pin = String(body.adminPin || request.headers.get('X-Owner-Pin') || '').trim();
        if (!owner && pin.length < 4) {
          return jsonResponse(request, env, { error: 'رمز المدير يجب أن يكون 4 أرقام أو أحرف على الأقل.' }, 400);
        }

        const shareAmount = Number(body.shareAmount);
        if (!Number.isFinite(shareAmount) || shareAmount <= 0) {
          return jsonResponse(request, env, { error: 'قيمة السهم غير صالحة.' }, 400);
        }

        const id = generateId();
        const shares = ensureShareTokens(body.shares, []);
        const adminPinHash = pin.length >= 4 ? await hashPinPbkdf2(pin) : null;

        const record = {
          id,
          name: String(body.name || 'جمعية جديدة').trim().slice(0, 80),
          shareAmount,
          currency: sanitizeCurrency(body.currency, '$'),
          usdRate: sanitizeUsdRate(body.usdRate, DEFAULT_USD_RATE),
          startMonth: String(body.startMonth || '2026-12').slice(0, 20),
          activeMonthIndex: 0,
          isPublic: Boolean(body.isPublic),
          openSeats: Math.max(0, Math.min(100, Number(body.openSeats) || 0)),
          organizerName: String(body.organizerName || '').trim().slice(0, 60),
          organizerPhone: normalizePhone(body.organizerPhone).slice(0, 15),
          whishNumber: String(body.whishNumber || '').replace(/[^0-9+]/g, '').slice(0, 20),
          shares,
          payments: body.payments || {},
          payouts: body.payouts || {},
          notifications: [],
          swapRequests: [],
          adminPinHash,
          ownerPhone: owner ? owner.phone : null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };

        await env.JAMIYYA_KV.put(`jam:${id}`, JSON.stringify(record));
        await syncMemberPhoneIndex(env, id, [], record.shares);
        await syncPublicJamiyyaIndex(env, record);

        if (owner) {
          owner.jamiyyaIds = [id, ...(owner.jamiyyaIds || []).filter(x => x !== id)];
          await env.JAMIYYA_KV.put(`owner:${owner.phone}`, JSON.stringify(owner));
        }

        return jsonResponse(request, env, { id, jamiyya: stripSecrets(record) }, 201);
      }

      // Match /api/jamiyya/:id and sub-routes
      const match = path.match(/^\/api\/jamiyya\/([a-zA-Z0-9_-]+)(?:\/([a-z-]+))?$/);
      if (!match) {
        return jsonResponse(request, env, { error: 'Not Found' }, 404);
      }

      const jamId = match[1];
      const subAction = match[2] || '';
      const raw = await env.JAMIYYA_KV.get(`jam:${jamId}`);
      if (!raw) {
        return jsonResponse(request, env, { error: 'الجمعية غير موجودة أو تم حذفها.' }, 404);
      }
      const record = JSON.parse(raw);

      // 7. Public / Personal Member View (GET /api/jamiyya/:id?m=<memberToken>)
      if (!subAction && request.method === 'GET') {
        const viewerToken = url.searchParams.get('m') || '';
        return jsonResponse(request, env, { jamiyya: sanitizeForMember(record, viewerToken) });
      }

      // 8. Admin Auth for single Jam'iyya
      if (subAction === 'admin-auth' && request.method === 'POST') {
        const rl = await checkRateLimit(env, 'admin-auth', `${getClientIp(request)}:${jamId}`, 12, 300);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'محاولات كثيرة. يرجى الانتظار 5 دقائق.' }, 429);
        }

        const body = await request.json();
        const pin = String(body.adminPin || '').trim();
        const owner = await verifyOwnerHeaders(request, env);
        const ownerOk = owner && (owner.phone === record.ownerPhone || (owner.jamiyyaIds || []).includes(record.id));
        const pinOk = !ownerOk && pin && await verifyRecordAdminPin(env, record, pin);
        if (!ownerOk && !pinOk) {
          return jsonResponse(request, env, { error: 'رمز المدير غير صحيح.' }, 403);
        }
        const ensured = ensureShareTokens(record.shares, record.shares);
        const changed = ensured.some((s, idx) => !record.shares[idx] || !record.shares[idx].memberToken);
        if (changed) {
          record.shares = ensured;
          await env.JAMIYYA_KV.put(`jam:${jamId}`, JSON.stringify(record));
        }
        return jsonResponse(request, env, { jamiyya: stripSecrets(record) });
      }

      // 9. Member Submit Swap Request
      if (subAction === 'swap-request' && request.method === 'POST') {
        const rl = await checkRateLimit(env, 'swap', `${getClientIp(request)}:${jamId}`, 10, 300);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'تم إرسال عدة طلبات مؤخراً. يرجى الانتظار قليلاً.' }, 429);
        }

        const body = await request.json();
        const shareId = String(body.shareId || '').trim();
        const toMonth = Number(body.toMonth);
        const note = String(body.note || '').trim().slice(0, 200);

        const share = (record.shares || []).find(s => s.id === shareId);
        if (!share) {
          return jsonResponse(request, env, { error: 'لم يتم العثور على السهم المحدد.' }, 400);
        }
        if (Number.isNaN(toMonth) || toMonth < 0 || toMonth === Number(share.turnIndex)) {
          return jsonResponse(request, env, { error: 'يرجى اختيار شهر مختلف عن دورك الحالي.' }, 400);
        }

        const newReq = {
          id: 'req_' + Date.now() + '_' + Math.floor(Math.random() * 1000),
          shareId: share.id,
          requesterName: share.name,
          requesterPhone: share.phone || '',
          fromMonth: Number(share.turnIndex),
          toMonth,
          note,
          status: 'pending',
          createdAt: new Date().toISOString(),
        };

        record.swapRequests = [newReq, ...(record.swapRequests || [])].slice(0, 50);
        record.notifications = [{
          id: 'ntf_' + Date.now(),
          type: 'swap_request',
          text: `طلب تبديل دور جديد من ${share.name} (الدورة ${Number(share.turnIndex) + 1} ← الدورة ${toMonth + 1})`,
          createdAt: new Date().toISOString(),
        }, ...(record.notifications || [])].slice(0, 40);
        record.updatedAt = new Date().toISOString();
        await env.JAMIYYA_KV.put(`jam:${jamId}`, JSON.stringify(record));

        return jsonResponse(request, env, {
          message: 'تم إرسال طلب تبديل الدور إلى مدير الجمعية بانتظار موافقته.',
          jamiyya: sanitizeForMember(record, url.searchParams.get('m') || ''),
        }, 201);
      }

      // 9b. Member: "I sent the Whish transfer" → records a pending payment for admin review
      if (subAction === 'whish-claim' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const token = String(url.searchParams.get('m') || body.m || '').trim();
        const shareId = String(body.shareId || '').trim();
        const share = (record.shares || []).find(s => s.id === shareId);
        if (!token || !share || !share.memberToken || !timingSafeEqualStr(token, String(share.memberToken))) {
          return jsonResponse(request, env, { error: 'رابط العضو غير صالح.' }, 403);
        }
        if (!String(record.whishNumber || '').trim()) {
          return jsonResponse(request, env, { error: 'الدفع عبر Whish غير مفعّل في هذه الجمعية.' }, 400);
        }
        const rl = await checkRateLimit(env, 'whish-claim', `${getClientIp(request)}:${jamId}`, 5, 600);
        if (!rl.allowed) {
          return jsonResponse(request, env, { error: 'تم إرسال عدة طلبات مؤخراً. حاول بعد قليل.' }, 429);
        }
        const totalShares = Math.round((record.shares || []).reduce((a, s) => a + Number(s.ratio || 1), 0) * 100) / 100;
        const maxTurn = (record.shares || []).reduce((m, s) => Math.max(m, Number(s.turnIndex || 0)), 0);
        const totalMonths = Math.max(1, Math.ceil(totalShares), maxTurn + 1);
        const mIdx = Math.min(totalMonths - 1, Math.max(0, Number(record.activeMonthIndex) || 0));
        const fr = Math.round((totalShares - Math.floor(totalShares)) * 100) / 100;
        const cf = (fr > 0 && fr < 1 && mIdx === totalMonths - 1) ? fr : 1;
        const due = Math.round(Number(share.ratio || 1) * Number(record.shareAmount || 0) * cf * 100) / 100;
        const key = `${mIdx}_${share.id}`;
        const raw = (record.payments || {})[key];
        let paid = 0;
        let logs = [];
        if (raw === true) {
          paid = due;
        } else if (raw && typeof raw === 'object') {
          paid = Math.round(Number(raw.paidAmount || 0) * 100) / 100;
          logs = Array.isArray(raw.logs) ? raw.logs.slice() : [];
        }
        const remaining = Math.max(0, Math.round((due - paid) * 100) / 100);
        if (remaining <= 0.01) {
          return jsonResponse(request, env, { error: 'ما في مبلغ متبقي عليك هذا الشهر.' }, 400);
        }
        if (logs.some(l => l && l.pending)) {
          return jsonResponse(request, env, { error: 'عندك مبلغ بانتظار المراجعة لهذا الشهر بالفعل.' }, 409);
        }
        const reqAmt = body.amount !== undefined ? Number(body.amount) : remaining;
        const amount = Math.round(Math.min(remaining, Number.isFinite(reqAmt) && reqAmt > 0 ? reqAmt : remaining) * 100) / 100;
        if (amount <= 0) {
          return jsonResponse(request, env, { error: 'المبلغ غير صالح.' }, 400);
        }
        const nowIso = new Date().toISOString();
        const logId = 'p_' + Date.now() + '_w_' + Math.floor(Math.random() * 1000);
        const note = String(body.note || '').trim().slice(0, 100);
        logs.unshift({
          id: logId,
          amount,
          date: nowIso.slice(0, 10),
          note: note || 'تحويل Whish',
          pending: true,
          createdAt: nowIso,
        });
        const tot = Math.round(logs.reduce((acc, l) => acc + Number(l.amount || 0), 0) * 100) / 100;
        record.payments = { ...(record.payments || {}), [key]: { paidAmount: tot, logs } };
        record.notifications = [{
          id: 'ntf_' + Date.now(),
          type: 'whish_claim',
          text: `أبلغ ${share.name} عن تحويل Whish بمبلغ ${amount} (الشهر ${mIdx + 1}) — بانتظار المراجعة`,
          createdAt: nowIso,
        }, ...(record.notifications || [])].slice(0, 40);
        record.updatedAt = nowIso;
        await env.JAMIYYA_KV.put(`jam:${jamId}`, JSON.stringify(record));
        return jsonResponse(request, env, {
          message: 'تم تسجيل دفعتك بانتظار مراجعة المدير.',
          logId,
          jamiyya: sanitizeForMember(record, token),
        }, 201);
      }

      // 9a. Admin: Send a Web Push notification to one member's phone (POST /api/jamiyya/:id/notify-member)
      if (subAction === 'notify-member' && request.method === 'POST') {
        const auth = await authorizeAdminAndCheckPlan(request, env, record);
        if (!auth.ok) {
          return jsonResponse(request, env, { error: auth.error, code: auth.code }, auth.status);
        }
        const body = await request.json().catch(() => ({}));
        const shareId = String(body.shareId || '').trim();
        const share = (record.shares || []).find(s => s.id === shareId);
        if (!share) {
          return jsonResponse(request, env, { error: 'لم يتم العثور على العضو.' }, 400);
        }
        const subRaw = share.memberToken ? await env.JAMIYYA_KV.get(`push:${share.memberToken}`) : null;
        if (!subRaw) {
          return jsonResponse(request, env, { sent: false, reason: 'not_subscribed', message: 'العضو ما فعّل الإشعارات على تليفونه بعد.' });
        }
        let sub;
        try { sub = JSON.parse(subRaw); } catch (e) { sub = null; }
        if (!sub || !sub.endpoint) {
          return jsonResponse(request, env, { sent: false, reason: 'not_subscribed' });
        }
        const title = String(body.title || 'جمعيتي').trim().slice(0, 80) || 'جمعيتي';
        const text = String(body.body || '').trim().slice(0, 300) || 'تم تسجيل دفعة جديدة في جمعيتك ✓';
        const payload = {
          title,
          body: text,
          data: {
            url: `https://abdullahjaber1452003-maker.github.io/jamiyya/?id=${encodeURIComponent(jamId)}&m=${encodeURIComponent(share.memberToken)}`,
          },
        };
        const result = await sendWebPush(env, sub, payload);
        if (result.gone) {
          await env.JAMIYYA_KV.delete(`push:${share.memberToken}`);
        }
        return jsonResponse(request, env, {
          sent: Boolean(result.ok),
          reason: result.ok ? null : (result.gone ? 'expired' : (result.reason || 'push_failed')),
        });
      }

      // 10. Admin Update (PUT /api/jamiyya/:id)
      if (!subAction && request.method === 'PUT') {
        const auth = await authorizeAdminAndCheckPlan(request, env, record);
        if (!auth.ok) {
          return jsonResponse(request, env, { error: auth.error, code: auth.code }, auth.status);
        }
        const body = await request.json();

        const nextShareAmount = body.shareAmount !== undefined ? Number(body.shareAmount) : Number(record.shareAmount);
        if (!Number.isFinite(nextShareAmount) || nextShareAmount <= 0) {
          return jsonResponse(request, env, { error: 'قيمة السهم غير صالحة.' }, 400);
        }

        const nextShares = Array.isArray(body.shares)
          ? ensureShareTokens(body.shares, record.shares)
          : ensureShareTokens(record.shares, record.shares);

        const updated = {
          ...record,
          name: body.name !== undefined ? String(body.name).trim().slice(0, 80) : record.name,
          shareAmount: nextShareAmount,
          currency: body.currency !== undefined ? sanitizeCurrency(body.currency, record.currency) : sanitizeCurrency(record.currency, '$'),
          usdRate: body.usdRate !== undefined ? sanitizeUsdRate(body.usdRate, record.usdRate) : sanitizeUsdRate(record.usdRate, DEFAULT_USD_RATE),
          startMonth: body.startMonth !== undefined ? String(body.startMonth).slice(0, 20) : record.startMonth,
          activeMonthIndex: body.activeMonthIndex !== undefined ? Math.max(0, Number(body.activeMonthIndex) || 0) : record.activeMonthIndex,
          isPublic: body.isPublic !== undefined ? Boolean(body.isPublic) : Boolean(record.isPublic),
          openSeats: body.openSeats !== undefined ? Math.max(0, Math.min(100, Number(body.openSeats) || 0)) : Number(record.openSeats || 0),
          organizerName: body.organizerName !== undefined ? String(body.organizerName).trim().slice(0, 60) : (record.organizerName || ''),
          organizerPhone: body.organizerPhone !== undefined ? normalizePhone(body.organizerPhone).slice(0, 15) : (record.organizerPhone || ''),
          whishNumber: body.whishNumber !== undefined ? String(body.whishNumber || '').replace(/[^0-9+]/g, '').slice(0, 20) : (record.whishNumber || ''),
          shares: nextShares,
          payments: body.payments !== undefined ? body.payments : record.payments,
          payouts: body.payouts !== undefined ? body.payouts : record.payouts,
          swapRequests: Array.isArray(body.swapRequests) ? body.swapRequests.slice(0, 50) : record.swapRequests,
          notifications: Array.isArray(body.notifications) ? body.notifications.slice(0, 40) : (record.notifications || []),
          updatedAt: new Date().toISOString(),
        };

        await env.JAMIYYA_KV.put(`jam:${jamId}`, JSON.stringify(updated));
        await syncMemberPhoneIndex(env, jamId, record.shares, updated.shares);
        await syncPublicJamiyyaIndex(env, updated);
        return jsonResponse(request, env, { jamiyya: stripSecrets(updated) });
      }

      // 11. Admin Delete (DELETE /api/jamiyya/:id)
      if (!subAction && request.method === 'DELETE') {
        const auth = await authorizeAdminAndCheckPlan(request, env, record);
        if (!auth.ok) {
          return jsonResponse(request, env, { error: auth.error, code: auth.code }, auth.status);
        }
        await env.JAMIYYA_KV.delete(`jam:${jamId}`);
        await syncMemberPhoneIndex(env, jamId, record.shares, []);
        await removeFromPublicIndex(env, jamId);
        if (auth.owner) {
          auth.owner.jamiyyaIds = (auth.owner.jamiyyaIds || []).filter(x => x !== jamId);
          await env.JAMIYYA_KV.put(`owner:${auth.owner.phone}`, JSON.stringify(auth.owner));
        }
        return jsonResponse(request, env, { deleted: true });
      }

      return jsonResponse(request, env, { error: 'Method Not Allowed' }, 405);
    } catch (err) {
      return jsonResponse(request, env, { error: 'خطأ في الخادم.' }, 500);
    }
  },
};
