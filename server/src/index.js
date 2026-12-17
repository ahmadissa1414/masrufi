// Masrufi push server: stores Web Push subscriptions and sends wait-list reminders on a cron.
const enc = new TextEncoder();
const b64u = {
  enc: b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  dec: s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
};
const cat = (...a) => { const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

// RFC 8291 (aes128gcm) payload encryption
export async function encryptPayload(sub, payload) {
  const ua = b64u.dec(sub.keys.p256dh), auth = b64u.dec(sub.keys.auth);
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, kp.privateKey, 256));
  const prkKey = await hmac(auth, shared);
  const ikm = await hmac(prkKey, cat(enc.encode('WebPush: info\0'), ua, asPub, new Uint8Array([1])));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(enc.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, cat(enc.encode('Content-Encoding: nonce\0'), new Uint8Array([1])))).slice(0, 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(enc.encode(payload), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);
}

// VAPID keys: made once on first use and kept in KV (env vars win when set, for tests)
async function keys(env) {
  if (env.VAPID_PRIVATE_JWK && env.VAPID_PUBLIC) return { jwk: env.VAPID_PRIVATE_JWK, pub: env.VAPID_PUBLIC };
  let k = env.KV ? await env.KV.get('vapid', 'json') : null;
  if (!k) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    k = { jwk: JSON.stringify(await crypto.subtle.exportKey('jwk', kp.privateKey)), pub: b64u.enc(await crypto.subtle.exportKey('raw', kp.publicKey)) };
    await env.KV.put('vapid', JSON.stringify(k));
  }
  return k;
}

// RFC 8292 VAPID header
export async function vapidHeader(env, endpoint) {
  const kk = await keys(env);
  const h = b64u.enc(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const c = b64u.enc(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUB })));
  const key = await crypto.subtle.importKey('jwk', JSON.parse(kk.jwk), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + c));
  return `vapid t=${h}.${c}.${b64u.enc(sig)}, k=${kk.pub}`;
}

async function sendPush(env, sub, msg) {
  const body = await encryptPayload(sub, JSON.stringify(msg));
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: { Authorization: await vapidHeader(env, sub.endpoint), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'normal' },
    body
  });
  return r.status;
}

/* ---------- tips (written in advance, by kind of product) ---------- */
const KINDS = [
  ['tech', /جوال|ايفون|آيفون|أيفون|سامسونج|سماع|ايربود|إيربود|لابتوب|لاب توب|ماك|ايباد|آيباد|بلايستيشن|بلاي ستيشن|سوني|اكس بوكس|إكس بوكس|شاشة|تلفزيون|كاميرا|جهاز|قيمنق|ماوس|كيبورد|نينتندو|درون|ساعة ذكية|ابل ووتش/],
  ['clothes', /ثوب|ثياب|جزم|حذاء|جوتي|شنط|عطر|نظار|ملابس|قميص|جاكيت|بنطلون|شماغ|غتر|كاب|تيشيرت|بدلة|ساعة/],
  ['car', /سيار|كفر|جنوط|تظليل|زينة|موتر|دباب/],
  ['home', /كنب|سرير|طاول|مكيف|ثلاج|غسال|أثاث|اثاث|مكنس|مكينة|فرن|مطبخ|ستار|سجاد/],
  ['trip', /سفر|تذكر|فندق|رحل|حجز|طيران|منتجع/]
];
const TIPS = {
  tech: ['وش الشي اللي بيسويه {n} وجهازك الحالي ما يسويه؟ إذا ما لقيت سبب واضح، غالبًا تقدر تستغني عنه.',
    'عيب: الأجهزة تفقد قيمتها بسرعة، وغالبًا ينزل موديل أحدث خلال أشهر ويرخص السعر.',
    'إذا قررت تشتري: قارن السعر في أكثر من متجر، وشوف المستعمل النظيف أو موديل السنة اللي قبل. الفرق كبير والاستخدام نفسه.'],
  clothes: ['كم مرة بتلبس {n} فعلًا؟ اقسم السعر على عدد المرات وشوف كم تكلفك المرة الوحدة.',
    'عيب: حماس الشي الجديد يخف بعد أسبوع، وأغلب الدولاب يتلبس منه جزء بسيط.',
    'إذا تحتاجه فعلًا: انتظر مواسم التخفيضات، أو دوّر على نفس الستايل بماركة أرخص.'],
  car: ['هل {n} ضرورة للسلامة أو الصيانة، ولا تحسين شكلي؟',
    'عيب: الإضافات الكمالية ما ترفع قيمة السيارة عند البيع، وأحيانًا تنقصها.',
    'إذا هي صيانة ضرورية لا تأجلها كثير. وإذا كمالية، اسأل أكثر من محل عن السعر.'],
  home: ['وين بتحط {n} وكم مرة بتستخدمه في الأسبوع؟',
    'عيب: الأغراض الكبيرة تاخذ مكان وتحتاج صيانة، وبيعها بعدين صعب وبسعر أقل بكثير.',
    'قارن المواصفات والضمان، وشوف إذا فيه تقسيط بدون فوائد أو مستعمل بحالة ممتازة.'],
  trip: ['هل الوقت مناسب لـ {n}، ولا لو أجلته شهر أو شهرين يكون أريح لميزانيتك؟',
    'عيب: تكلفة السفر الحقيقية دايمًا أكثر من سعر التذكرة: أكل ومواصلات ومشتريات.',
    'الحجز المبكر وأيام وسط الأسبوع غالبًا أرخص. حط ميزانية كاملة للرحلة قبل ما تحجز.'],
  general: ['لو ما شفت إعلان أو أحد عنده {n}، كنت بتفكر تشتريه؟',
    'عيب: أغلب المشتريات الاندفاعية تنسى بعد أسبوعين، والفلوس ما ترجع.',
    'إذا لسه تبغاه بعد المهلة، غالبًا تحتاجه فعلًا. قارن الأسعار قبل ما تشتري.']
};
const daysTxt = d => d === 1 ? 'يوم' : d === 2 ? 'يومين' : d <= 10 ? `${d} أيام` : `${fmtN(d)} يوم`;
const fmtN = n => new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(n);
export function message(r, i) {
  const kind = (KINDS.find(([, re]) => re.test(r.name)) || ['general'])[0];
  const t = TIPS[kind], n = r.name;
  const cost = r.price > 0 ? `${n} بـ ${fmtN(r.price)} ر.س` + (r.perDay > 0 ? `، يعني تقريبًا ${daysTxt(Math.max(1, Math.round(r.price / r.perDay)))} من مصروفك اليومي.` : '.') : '';
  const last = i === r.times.length - 1;
  const bodies = [t[0].replaceAll('{n}', n), [cost, t[1]].filter(Boolean).join(' '), t[2].replaceAll('{n}', n)];
  return {
    title: last ? `خلصت مهلة ${n}` : `تفكير في ${n}`,
    body: last ? `قرّر الحين: تشتريه، ولا توفّر ${r.price > 0 ? fmtN(r.price) + ' ر.س' : 'فلوسك'}؟` : bodies[Math.min(i, 2)],
    tag: 'wish-' + r.wishId + '-' + i
  };
}

// 4 reminders spread over the wait, moved out of night hours (Riyadh, UTC+3)
export function schedule(added, hours) {
  const out = [];
  for (const f of [0.25, 0.5, 0.75, 1]) {
    let t = added + f * hours * 3600e3;
    const local = new Date(t + 3 * 3600e3), h = local.getUTCHours();
    if (h >= 23 || h < 8) {
      const d = new Date(local); if (h >= 23) d.setUTCDate(d.getUTCDate() + 1);
      d.setUTCHours(9, 0, 0, 0); t = Math.max(t, d.getTime() - 3 * 3600e3);
    }
    out.push(Math.round(t));
  }
  for (let i = 1; i < out.length; i++) if (out[i] <= out[i - 1]) out[i] = out[i - 1] + 30 * 60e3;
  return out;
}

const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'Content-Type': 'application/json', ...CORS } });
const okId = s => typeof s === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(s);

async function due(env) {
  const now = Date.now();
  let cursor;
  do {
    const page = await env.KV.list({ prefix: 'r:', cursor });
    for (const k of page.keys) {
      if (!k.metadata || k.metadata.next > now) continue;
      const r = await env.KV.get(k.name, 'json'); if (!r) continue;
      const sub = await env.KV.get('s:' + r.subId, 'json');
      if (!sub) { await env.KV.delete(k.name); continue; }
      const st = await sendPush(env, sub, message(r, r.i));
      if (st === 404 || st === 410) { await env.KV.delete('s:' + r.subId); await env.KV.delete(k.name); continue; }
      r.i++;
      if (r.i >= r.times.length) await env.KV.delete(k.name);
      else await env.KV.put(k.name, JSON.stringify(r), { metadata: { next: r.times[r.i] }, expirationTtl: 60 * 60 * 24 * 40 });
    }
    cursor = page.list_complete ? null : page.cursor;
  } while (cursor);
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const { pathname } = new URL(req.url);
    if (req.method === 'GET' && pathname === '/') return json({ ok: true, key: (await keys(env)).pub });
    if (req.method !== 'POST') return json({ error: 'not found' }, 404);
    let b; try { b = await req.json(); } catch { return json({ error: 'bad json' }, 400); }
    if (pathname === '/subscribe') {
      const s = b.sub;
      if (!s || typeof s.endpoint !== 'string' || !(/^https:\/\//.test(s.endpoint) || (env.DEV && /^http:\/\/127\.0\.0\.1/.test(s.endpoint))) || !s.keys?.p256dh || !s.keys?.auth) return json({ error: 'bad sub' }, 400);
      const id = okId(b.id) ? b.id : crypto.randomUUID().replace(/-/g, '');
      await env.KV.put('s:' + id, JSON.stringify({ endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } }), { expirationTtl: 60 * 60 * 24 * 400 });
      return json({ id });
    }
    if (!okId(b.id) || !(await env.KV.get('s:' + b.id))) return json({ error: 'unknown id' }, 404);
    if (pathname === '/schedule') {
      const w = b.wish || {};
      if (!okId(String(w.id || '')) || typeof w.name !== 'string') return json({ error: 'bad wish' }, 400);
      const hours = Math.min(720, Math.max(1, +w.hours || 48)), added = Math.min(Date.now(), +w.added || Date.now());
      const r = { subId: b.id, wishId: w.id, name: w.name.trim().slice(0, 60), price: Math.max(0, +w.price || 0), perDay: Math.max(0, +w.perDay || 0), times: schedule(added, hours), i: 0 };
      while (r.i < r.times.length - 1 && r.times[r.i] < Date.now() - 3600e3) r.i++;
      await env.KV.put(`r:${b.id}:${w.id}`, JSON.stringify(r), { metadata: { next: r.times[r.i] }, expirationTtl: 60 * 60 * 24 * 40 });
      return json({ ok: true, times: r.times.slice(r.i) });
    }
    if (pathname === '/cancel') { if (okId(String(b.wishId || ''))) await env.KV.delete(`r:${b.id}:${b.wishId}`); return json({ ok: true }); }
    if (pathname === '/test') {
      const sub = await env.KV.get('s:' + b.id, 'json');
      const st = await sendPush(env, sub, { title: 'مصروفي', body: 'تمام! الإشعارات شغالة. بنرسل لك نصايح عن أي شي تحطه في قائمة التريّث.', tag: 'test' });
      return json({ status: st }, st < 300 ? 200 : 502);
    }
    return json({ error: 'not found' }, 404);
  },
  async scheduled(_e, env, ctx) { ctx.waitUntil(due(env)); }
};
