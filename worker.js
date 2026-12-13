// Cloudflare Worker: вход через Discord и по паролю для сайта "Личные дела".
// Настройки (Settings -> Variables and Secrets):
//   SITE_URL                 - https://shinza1.github.io/ODRP3igroks/
//   DISCORD_CLIENT_ID        - из Discord Developer Portal
//   DISCORD_CLIENT_SECRET    - из Discord Developer Portal (Secret)
//   FIREBASE_SERVICE_ACCOUNT - всё содержимое JSON-ключа Firebase (Secret)
//   PASSWORD_PEPPER          - любая длинная случайная строка (Secret), после запуска НЕ менять
//   ADMIN_IDS                - Discord ID админов через запятую

const enc = new TextEncoder();
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64urlJson = (o) => b64url(enc.encode(JSON.stringify(o)));

async function signJwt(sa, payload) {
  const pem = sa.private_key.replace(/-----[^-]+-----|\s/g, '');
  const key = await crypto.subtle.importKey('pkcs8', Uint8Array.from(atob(pem), c => c.charCodeAt(0)),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const now = Math.floor(Date.now() / 1000);
  const data = b64urlJson({ alg: 'RS256', typ: 'JWT' }) + '.' +
    b64urlJson({ iat: now, exp: now + 3600, iss: sa.client_email, ...payload });
  return data + '.' + b64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(data)));
}

const customToken = (sa, uid, admin) => signJwt(sa, {
  sub: sa.client_email,
  aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
  uid, claims: { admin }
});

// ---- Firestore REST ----
async function firestore(sa) {
  const assertion = await signJwt(sa, {
    aud: 'https://oauth2.googleapis.com/token',
    scope: 'https://www.googleapis.com/auth/datastore'
  });
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion })
  });
  const { access_token } = await r.json();
  if (!access_token) throw new Error('Не удалось получить токен Google: проверьте FIREBASE_SERVICE_ACCOUNT');
  const base = `https://firestore.googleapis.com/v1/projects/${sa.project_id}/databases/(default)/documents`;
  const call = (path, method = 'GET', body) => fetch(base + path, {
    method,
    headers: { Authorization: `Bearer ${access_token}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const toFields = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) =>
    [k, v === null ? { nullValue: null } : typeof v === 'number' ? { integerValue: String(v) } : { stringValue: v }]));
  const fromDoc = (d) => Object.fromEntries(Object.entries(d.fields || {}).map(([k, v]) =>
    [k, 'integerValue' in v ? Number(v.integerValue) : v.stringValue ?? null]));
  const must = async (r) => { if (!r.ok) throw new Error('Firestore ' + r.status + ': ' + await r.text()); return r; };

  return {
    async get(col, id) {
      const r = await call(`/${col}/${encodeURIComponent(id)}`);
      if (r.status === 404) return null;
      await must(r);
      return fromDoc(await r.json());
    },
    // false, если документ уже существует
    async create(col, id, obj) {
      const r = await call(`/${col}?documentId=${encodeURIComponent(id)}`, 'POST', { fields: toFields(obj) });
      if (r.status === 409) return false;
      await must(r);
      return true;
    },
    // поля из mask, которых нет в obj, удаляются
    async patch(col, id, obj, mask = Object.keys(obj)) {
      const q = mask.map(f => 'updateMask.fieldPaths=' + f).join('&');
      await must(await call(`/${col}/${encodeURIComponent(id)}?${q}`, 'PATCH', { fields: toFields(obj) }));
    },
    async findByLogin(login) {
      const r = await must(await call(':runQuery', 'POST', { structuredQuery: {
        from: [{ collectionId: 'users' }], limit: 1,
        where: { fieldFilter: { field: { fieldPath: 'login' }, op: 'EQUAL', value: { stringValue: login } } }
      } }));
      const doc = (await r.json())[0]?.document;
      return doc ? { id: doc.name.split('/').pop(), ...fromDoc(doc) } : null;
    }
  };
}

// ---- Пароли ----
async function passwordHash(env, salt, password) {
  const key = await crypto.subtle.importKey('raw', enc.encode(env.PASSWORD_PEPPER),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(salt + ':' + password)));
}
const newSecret = async (env, password) => {
  const salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
  return { salt, hash: await passwordHash(env, salt, password), fails: 0, lockedUntil: 0 };
};
const loginKey = async (login) => b64url(await crypto.subtle.digest('SHA-256', enc.encode(login)));

async function register(env, sa, login, password) {
  if (login.length > 40) return { error: 'Слишком длинный ник' };
  if (password.length < 6) return { error: 'Пароль должен быть не менее 6 символов' };
  const db = await firestore(sa);
  if (await db.findByLogin(login)) return { error: 'Этот ник уже занят' };
  const uid = 'u_' + crypto.randomUUID();
  if (!await db.create('logins', await loginKey(login), { uid })) return { error: 'Этот ник уже занят' };
  await db.create('secrets', uid, await newSecret(env, password));
  await db.create('users', uid, { login, nick: login, avatar: null });
  return { ok: true };
}

async function passwordLogin(env, sa, login, password) {
  const db = await firestore(sa);
  const user = await db.findByLogin(login);
  const wrong = { error: 'Неверный ник или пароль' };
  if (!user) return wrong;
  const secret = await db.get('secrets', user.id);
  if (secret) {
    if (secret.lockedUntil > Date.now()) return { error: 'Слишком много попыток, подождите 15 минут' };
    if (await passwordHash(env, secret.salt, password) !== secret.hash) {
      const fails = secret.fails + 1;
      await db.patch('secrets', user.id, fails >= 10
        ? { fails: 0, lockedUntil: Date.now() + 15 * 60 * 1000 } : { fails });
      return wrong;
    }
    if (secret.fails) await db.patch('secrets', user.id, { fails: 0 });
  } else {
    // Старый аккаунт с открытым паролем: переносим в хеш и удаляем открытый пароль
    if (!user.password || user.password !== password) return wrong;
    await db.create('secrets', user.id, await newSecret(env, password));
    await db.patch('users', user.id, {}, ['password']);
  }
  return { token: await customToken(sa, user.id, false) };
}

// ---- HTTP ----
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const site = new URL(env.SITE_URL);
    const cors = {
      'Access-Control-Allow-Origin': site.origin,
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Allow-Methods': 'POST, OPTIONS'
    };
    const json = (body, status = 200) => Response.json(body, { status, headers: cors });
    const back = (hash) => new Response(null, { status: 302, headers: {
      Location: site.href.split('#')[0] + '#' + new URLSearchParams(hash),
      'Set-Cookie': 'st=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'
    } });
    const redirectUri = url.origin + '/discord/callback';

    try {
      if (request.method === 'OPTIONS') return new Response(null, { headers: cors });

      if (url.pathname === '/discord/start') {
        const state = crypto.randomUUID() + '.' + (url.searchParams.get('n') || '').replace(/[^\w-]/g, '');
        const to = 'https://discord.com/oauth2/authorize?' + new URLSearchParams({
          client_id: env.DISCORD_CLIENT_ID, redirect_uri: redirectUri,
          response_type: 'code', scope: 'identify', state
        });
        return new Response(null, { status: 302, headers: {
          Location: to,
          'Set-Cookie': `st=${state}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax`
        } });
      }

      if (url.pathname === '/discord/callback') {
        const state = url.searchParams.get('state') || '';
        const cookie = (request.headers.get('Cookie') || '').match(/(?:^|; )st=([^;]+)/)?.[1];
        const code = url.searchParams.get('code');
        if (!code || !state || state !== cookie) return back({ error: 'Вход через Discord отменён или устарел' });

        const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
          method: 'POST',
          body: new URLSearchParams({
            client_id: env.DISCORD_CLIENT_ID, client_secret: env.DISCORD_CLIENT_SECRET,
            grant_type: 'authorization_code', code, redirect_uri: redirectUri
          })
        });
        if (!tokenRes.ok) throw new Error('Discord token ' + tokenRes.status + ': ' + await tokenRes.text());
        const { access_token } = await tokenRes.json();
        const meRes = await fetch('https://discord.com/api/users/@me', {
          headers: { Authorization: `Bearer ${access_token}` }
        });
        if (!meRes.ok) throw new Error('Discord user ' + meRes.status);
        const me = await meRes.json();

        const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
        const uid = 'discord:' + me.id;
        const db = await firestore(sa);
        await db.create('users', uid, {
          login: uid,
          discord: me.username,
          nick: me.global_name || me.username,
          avatar: me.avatar ? `https://cdn.discordapp.com/avatars/${me.id}/${me.avatar}.png?size=256` : null
        }); // если профиль уже есть, ник и аватар не перезаписываются
        const admin = (env.ADMIN_IDS || '').split(',').map(s => s.trim()).includes(me.id);
        return back({ token: await customToken(sa, uid, admin), n: state.split('.')[1] });
      }

      if (request.method === 'POST' && (url.pathname === '/login' || url.pathname === '/register')) {
        if (request.headers.get('Origin') !== site.origin) return json({ error: 'Запрос не с вашего сайта' }, 403);
        const body = await request.json();
        const login = String(body.login || '').trim();
        const password = String(body.password || '').trim();
        if (!login || !password) return json({ error: 'Заполните все поля' });
        const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
        return json(await (url.pathname === '/login' ? passwordLogin : register)(env, sa, login, password));
      }

      return new Response('Not found', { status: 404 });
    } catch (e) {
      console.error(e);
      if (url.pathname.startsWith('/discord/')) return back({ error: 'Ошибка входа через Discord' });
      return json({ error: 'Ошибка сервера' }, 500);
    }
  }
};
