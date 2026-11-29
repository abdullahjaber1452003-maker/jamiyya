/**
 * جمعيتي — Cloudflare Worker + KV Backend (v4.1 — Unified Admin + Member Phone Sync)
 *
 * KV Binding required: JAMIYYA_KV
 */

const LIFETIME_PRO_PHONES = ['79117048', '96179117048', '079117048'];
const TRIAL_DAYS = 30;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Admin-Pin, X-Owner-Phone, X-Owner-Pin',
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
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

function isSuperAdminPhone(phone) {
  const norm = normalizePhone(phone);
  const key = phoneLookupKey(phone);
  return LIFETIME_PRO_PHONES.includes(norm) || LIFETIME_PRO_PHONES.some(p => phoneLookupKey(p) === key);
}

function getSubscriptionStatus(owner) {
  if (!owner) {
    return { plan: 'guest', isPro: true, isSuperAdmin: false, daysLeft: TRIAL_DAYS, expiresAt: null };
  }
  const superAdmin = isSuperAdminPhone(owner.phone);
  if (superAdmin || owner.lifetimePro) {
    return {
      plan: 'lifetime_pro',
      isPro: true,
      isSuperAdmin: superAdmin,
      daysLeft: 9999,
      expiresAt: null,
    };
  }
  const now = Date.now();
  const proMs = owner.proUntil ? new Date(owner.proUntil).getTime() : 0;
  if (proMs > now) {
    return {
      plan: 'pro',
      isPro: true,
      isSuperAdmin: false,
      daysLeft: Math.max(1, Math.ceil((proMs - now) / 86400000)),
      expiresAt: owner.proUntil,
    };
  }
  const createdMs = owner.createdAt ? new Date(owner.createdAt).getTime() : now;
  const trialIso = owner.trialEndsAt || new Date(createdMs + TRIAL_DAYS * 86400000).toISOString();
  const trialMs = new Date(trialIso).getTime();
  if (trialMs > now) {
    return {
      plan: 'trial',
      isPro: true,
      isSuperAdmin: false,
      daysLeft: Math.max(1, Math.ceil((trialMs - now) / 86400000)),
      expiresAt: trialIso,
    };
  }
  return {
    plan: 'expired',
    isPro: false,
    isSuperAdmin: false,
    daysLeft: 0,
    expiresAt: owner.proUntil || trialIso,
  };
}

async function hashPin(phone, pin) {
  const data = new TextEncoder().encode(`jamiyya_v2:${phone}:${pin}`);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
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

function sanitizeForMember(jam) {
  return {
    id: jam.id,
    name: jam.name,
    shareAmount: jam.shareAmount,
    currency: jam.currency,
    startMonth: jam.startMonth,
    activeMonthIndex: jam.activeMonthIndex || 0,
    shares: (jam.shares || []).map(s => ({
      id: s.id,
      name: s.name,
      ratio: s.ratio,
      turnIndex: s.turnIndex,
      payPlan: s.payPlan || 'monthly',
    })),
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
  };
}

function stripSecrets(jam) {
  const { adminPin, ...clean } = jam;
  return { ...clean, isMemberOnly: false };
}

// Automatically index every member phone in a Jam'iyya so they can see all their joined Jam'iyyas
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
      joined.push(sanitizeForMember(JSON.parse(rawJam)));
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
  const hashed = await hashPin(phone, pin);
  if (hashed !== owner.pinHash) return null;
  return owner;
}

async function authorizeAdminAndCheckPlan(request, env, record) {
  const owner = await verifyOwnerHeaders(request, env);
  if (owner && (owner.phone === record.ownerPhone || (owner.jamiyyaIds || []).includes(record.id))) {
    const sub = getSubscriptionStatus(owner);
    if (!sub.isPro) {
      return { ok: false, status: 402, error: 'انتهت الفترة التجريبية أو الاشتراك. يرجى تجديد باقة Pro ($3/شهر) للمتابعة.', code: 'SUBSCRIPTION_EXPIRED' };
    }
    return { ok: true, owner };
  }
  const headerPin = String(request.headers.get('X-Admin-Pin') || '').trim();
  if (headerPin && record.adminPin && headerPin === record.adminPin) {
    if (record.ownerPhone) {
      const rawOwner = await env.JAMIYYA_KV.get(`owner:${record.ownerPhone}`);
      if (rawOwner) {
        const recOwner = JSON.parse(rawOwner);
        if (!getSubscriptionStatus(recOwner).isPro) {
          return { ok: false, status: 402, error: 'انتهت الفترة التجريبية أو الاشتراك. يرجى تجديد باقة Pro ($3/شهر) للمتابعة.', code: 'SUBSCRIPTION_EXPIRED' };
        }
      }
    }
    return { ok: true, owner: null };
  }
  return { ok: false, status: 403, error: 'غير مصرح — يرجى تسجيل الدخول كمدير.' };
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '');

    if (!env.JAMIYYA_KV) {
      return jsonResponse({ error: 'KV binding JAMIYYA_KV is not configured.' }, 500);
    }

    try {
      // 1. Register Account (POST /api/auth/register) — Works for both Admins & Members
      if (path === '/api/auth/register' && request.method === 'POST') {
        const body = await request.json();
        const phone = normalizePhone(body.phone);
        const pin = String(body.pin || '').trim();
        const name = String(body.name || '').trim() || 'مستخدم جمعيتي';

        if (phone.length < 6) {
          return jsonResponse({ error: 'يرجى إدخال رقم هاتف صحيح (6 أرقام على الأقل).' }, 400);
        }
        if (pin.length < 4) {
          return jsonResponse({ error: 'الرمز السري يجب أن يكون 4 أرقام أو أحرف على الأقل.' }, 400);
        }

        const existing = await env.JAMIYYA_KV.get(`owner:${phone}`);
        if (existing) {
          return jsonResponse({ error: 'هذا الرقم مسجل مسبقاً — اختر «تسجيل الدخول».' }, 409);
        }

        const pinHash = await hashPin(phone, pin);
        const now = new Date();
        const trialEndsAt = new Date(now.getTime() + TRIAL_DAYS * 86400000).toISOString();
        const ownerRecord = {
          phone,
          name,
          pinHash,
          jamiyyaIds: [],
          lifetimePro: isSuperAdminPhone(phone),
          trialEndsAt,
          proUntil: null,
          createdAt: now.toISOString(),
        };

        await env.JAMIYYA_KV.put(`owner:${phone}`, JSON.stringify(ownerRecord));
        const joinedJamiyyas = await fetchJoinedJamiyyasForPhone(env, phone, []);
        return jsonResponse({
          owner: { phone, name },
          subscription: getSubscriptionStatus(ownerRecord),
          jamiyyas: [],
          joinedJamiyyas,
        }, 201);
      }

      // 2. Login Account (POST /api/auth/login) — Returns Managed + Joined Jam'iyyas
      if (path === '/api/auth/login' && request.method === 'POST') {
        const body = await request.json();
        const phone = normalizePhone(body.phone);
        const pin = String(body.pin || '').trim();

        if (phone.length < 6 || !pin) {
          return jsonResponse({ error: 'يرجى إدخال رقم الهاتف والرمز السري.' }, 400);
        }

        const rawOwner = await env.JAMIYYA_KV.get(`owner:${phone}`);
        if (!rawOwner) {
          return jsonResponse({ error: 'لا يوجد حساب بهذا الرقم — أنشئ حساباً جديداً أولاً.' }, 404);
        }

        const owner = JSON.parse(rawOwner);
        const hashed = await hashPin(phone, pin);
        if (hashed !== owner.pinHash) {
          return jsonResponse({ error: 'الرمز السري غير صحيح.' }, 403);
        }

        const jamiyyas = [];
        const validIds = [];
        for (const jId of (owner.jamiyyaIds || [])) {
          const rawJam = await env.JAMIYYA_KV.get(`jam:${jId}`);
          if (rawJam) {
            jamiyyas.push(stripSecrets(JSON.parse(rawJam)));
            validIds.push(jId);
          }
        }

        if (validIds.length !== (owner.jamiyyaIds || []).length) {
          owner.jamiyyaIds = validIds;
          await env.JAMIYYA_KV.put(`owner:${phone}`, JSON.stringify(owner));
        }

        const joinedJamiyyas = await fetchJoinedJamiyyasForPhone(env, phone, validIds);

        return jsonResponse({
          owner: { phone: owner.phone, name: owner.name },
          subscription: getSubscriptionStatus(owner),
          jamiyyas,
          joinedJamiyyas,
        });
      }

      // 3. Redeem Pro Activation Code
      if (path === '/api/auth/redeem-code' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner) {
          return jsonResponse({ error: 'يرجى تسجيل الدخول بحسابك أولاً لتفعيل الكود.' }, 401);
        }
        const body = await request.json();
        const code = String(body.code || '').trim().toUpperCase();
        if (!code) {
          return jsonResponse({ error: 'يرجى إدخال كود التفعيل.' }, 400);
        }

        const rawCode = await env.JAMIYYA_KV.get(`code:${code}`);
        if (!rawCode) {
          return jsonResponse({ error: 'كود التفعيل غير صحيح.' }, 404);
        }
        const codeObj = JSON.parse(rawCode);
        if (codeObj.used) {
          return jsonResponse({ error: 'هذا الكود مستخدم مسبقاً.' }, 409);
        }

        const days = Number(codeObj.days) || 30;
        const now = Date.now();
        const baseMs = Math.max(
          now,
          owner.proUntil ? new Date(owner.proUntil).getTime() : 0,
          owner.trialEndsAt ? new Date(owner.trialEndsAt).getTime() : 0
        );
        owner.proUntil = new Date(baseMs + days * 86400000).toISOString();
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

        return jsonResponse({
          message: `تم تفعيل باقة Pro بنجاح لمدة ${days} يوماً!`,
          subscription: getSubscriptionStatus(owner),
        });
      }

      // 4. Super Admin: Generate Activation Code
      if (path === '/api/superadmin/generate-code' && request.method === 'POST') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone)) {
          return jsonResponse({ error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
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

        return jsonResponse({ code, days, recentCodes: updatedLog }, 201);
      }

      // 5. Super Admin: List Recent Codes
      if (path === '/api/superadmin/codes' && request.method === 'GET') {
        const owner = await verifyOwnerHeaders(request, env);
        if (!owner || !isSuperAdminPhone(owner.phone)) {
          return jsonResponse({ error: 'صلاحية خاصة بصاحب التطبيق فقط.' }, 403);
        }
        const rawLog = await env.JAMIYYA_KV.get('superadmin:codes_log');
        return jsonResponse({ recentCodes: rawLog ? JSON.parse(rawLog) : [] });
      }

      // 6. Create new Jam'iyya
      if (path === '/api/jamiyya' && request.method === 'POST') {
        const body = await request.json();
        const owner = await verifyOwnerHeaders(request, env);
        if (owner && !getSubscriptionStatus(owner).isPro) {
          return jsonResponse({
            error: 'انتهت الفترة التجريبية أو الاشتراك. يرجى تجديد باقة Pro ($3/شهر) لإنشاء جمعية جديدة.',
            code: 'SUBSCRIPTION_EXPIRED',
          }, 402);
        }
        const pin = String(body.adminPin || request.headers.get('X-Owner-Pin') || '').trim();
        if (!owner && pin.length < 4) {
          return jsonResponse({ error: 'رمز المدير يجب أن يكون 4 أرقام أو أحرف على الأقل.' }, 400);
        }

        const id = generateId();
        const record = {
          id,
          name: String(body.name || 'جمعية جديدة').trim(),
          shareAmount: Number(body.shareAmount) || 10,
          currency: String(body.currency || '$'),
          startMonth: String(body.startMonth || '2026-12'),
          activeMonthIndex: 0,
          shares: Array.isArray(body.shares) ? body.shares : [],
          payments: body.payments || {},
          payouts: body.payouts || {},
          notifications: [],
          swapRequests: [],
          adminPin: pin || '0000',
          ownerPhone: owner ? owner.phone : null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        };

        await env.JAMIYYA_KV.put(`jam:${id}`, JSON.stringify(record));
        await syncMemberPhoneIndex(env, id, [], record.shares);

        if (owner) {
          owner.jamiyyaIds = [id, ...(owner.jamiyyaIds || []).filter(x => x !== id)];
          await env.JAMIYYA_KV.put(`owner:${owner.phone}`, JSON.stringify(owner));
        }

        return jsonResponse({ id, jamiyya: stripSecrets(record) }, 201);
      }

      // Match /api/jamiyya/:id and sub-routes
      const match = path.match(/^\/api\/jamiyya\/([a-zA-Z0-9_-]+)(?:\/([a-z-]+))?$/);
      if (!match) {
        return jsonResponse({ error: 'Not Found' }, 404);
      }

      const jamId = match[1];
      const subAction = match[2] || '';
      const raw = await env.JAMIYYA_KV.get(`jam:${jamId}`);
      if (!raw) {
        return jsonResponse({ error: 'الجمعية غير موجودة أو تم حذفها.' }, 404);
      }
      const record = JSON.parse(raw);

      // 7. Public Member View (GET /api/jamiyya/:id)
      if (!subAction && request.method === 'GET') {
        return jsonResponse({ jamiyya: sanitizeForMember(record) });
      }

      // 8. Admin Auth for single Jam'iyya
      if (subAction === 'admin-auth' && request.method === 'POST') {
        const body = await request.json();
        const pin = String(body.adminPin || '').trim();
        const owner = await verifyOwnerHeaders(request, env);
        const ownerOk = owner && (owner.phone === record.ownerPhone || (owner.jamiyyaIds || []).includes(record.id));
        if (!ownerOk && (!pin || pin !== record.adminPin)) {
          return jsonResponse({ error: 'رمز المدير غير صحيح.' }, 403);
        }
        return jsonResponse({ jamiyya: stripSecrets(record) });
      }

      // 9. Member Submit Swap Request
      if (subAction === 'swap-request' && request.method === 'POST') {
        const body = await request.json();
        const shareId = String(body.shareId || '').trim();
        const toMonth = Number(body.toMonth);
        const note = String(body.note || '').trim().slice(0, 200);

        const share = (record.shares || []).find(s => s.id === shareId);
        if (!share) {
          return jsonResponse({ error: 'لم يتم العثور على السهم المحدد.' }, 400);
        }
        if (Number.isNaN(toMonth) || toMonth < 0 || toMonth === Number(share.turnIndex)) {
          return jsonResponse({ error: 'يرجى اختيار شهر مختلف عن دورك الحالي.' }, 400);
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

        return jsonResponse({
          message: 'تم إرسال طلب تبديل الدور إلى مدير الجمعية بانتظار موافقته.',
          jamiyya: sanitizeForMember(record),
        }, 201);
      }

      // 10. Admin Update (PUT /api/jamiyya/:id) — Auto-updates member phone index
      if (!subAction && request.method === 'PUT') {
        const auth = await authorizeAdminAndCheckPlan(request, env, record);
        if (!auth.ok) {
          return jsonResponse({ error: auth.error, code: auth.code }, auth.status);
        }
        const body = await request.json();
        const updated = {
          ...record,
          name: body.name !== undefined ? String(body.name).trim() : record.name,
          shareAmount: body.shareAmount !== undefined ? Number(body.shareAmount) : record.shareAmount,
          currency: body.currency !== undefined ? String(body.currency) : record.currency,
          startMonth: body.startMonth !== undefined ? String(body.startMonth) : record.startMonth,
          activeMonthIndex: body.activeMonthIndex !== undefined ? Number(body.activeMonthIndex) : record.activeMonthIndex,
          shares: Array.isArray(body.shares) ? body.shares : record.shares,
          payments: body.payments !== undefined ? body.payments : record.payments,
          payouts: body.payouts !== undefined ? body.payouts : record.payouts,
          swapRequests: Array.isArray(body.swapRequests) ? body.swapRequests : record.swapRequests,
          notifications: Array.isArray(body.notifications) ? body.notifications.slice(0, 40) : (record.notifications || []),
          updatedAt: new Date().toISOString(),
        };

        await env.JAMIYYA_KV.put(`jam:${jamId}`, JSON.stringify(updated));
        await syncMemberPhoneIndex(env, jamId, record.shares, updated.shares);
        return jsonResponse({ jamiyya: stripSecrets(updated) });
      }

      // 11. Admin Delete (DELETE /api/jamiyya/:id)
      if (!subAction && request.method === 'DELETE') {
        const auth = await authorizeAdminAndCheckPlan(request, env, record);
        if (!auth.ok) {
          return jsonResponse({ error: auth.error, code: auth.code }, auth.status);
        }
        await env.JAMIYYA_KV.delete(`jam:${jamId}`);
        await syncMemberPhoneIndex(env, jamId, record.shares, []);
        if (auth.owner) {
          auth.owner.jamiyyaIds = (auth.owner.jamiyyaIds || []).filter(x => x !== jamId);
          await env.JAMIYYA_KV.put(`owner:${auth.owner.phone}`, JSON.stringify(auth.owner));
        }
        return jsonResponse({ deleted: true });
      }

      return jsonResponse({ error: 'Method Not Allowed' }, 405);
    } catch (err) {
      return jsonResponse({ error: 'خطأ في الخادم: ' + (err.message || 'Unknown') }, 500);
    }
  },
};
