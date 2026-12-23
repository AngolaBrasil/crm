// CRM — Câmara de Comércio Angola Brasil
// Servidor Express: API REST + login + arquivos estáticos.
// Armazenamento: Supabase/Postgres quando DATABASE_URL estiver definido; senão, arquivo JSON local (testes).
require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const COLECOES = ['empresas', 'contatos', 'oportunidades', 'eventos', 'pedidos', 'episodios'];
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
// Usuários: ADMIN_USER/ADMIN_PASS e, opcionalmente, USERS="eduardo:senha,maria:senha".
const USUARIOS = new Map();
if (process.env.ADMIN_USER && process.env.ADMIN_PASS) USUARIOS.set(process.env.ADMIN_USER.trim().toLowerCase(), process.env.ADMIN_PASS);
for (const par of (process.env.USERS || '').split(',')) { const i = par.indexOf(':'); if (i > 0) { const u = par.slice(0, i).trim().toLowerCase(), p = par.slice(i + 1); if (u && p) USUARIOS.set(u, p); } }
if (!USUARIOS.size) console.warn('[aviso] nenhum usuário definido — defina ADMIN_USER/ADMIN_PASS antes de publicar.');
if (!process.env.SESSION_SECRET) console.warn('[aviso] SESSION_SECRET não definido — sessões expiram a cada reinício.');

/* ---------- armazenamento ---------- */
let store;
if (process.env.DATABASE_URL) {
  // Supabase (Postgres). Use a "connection string" do Supabase: Project Settings → Database.
  const { Pool } = require('pg');
  const local = /@(localhost|127\.0\.0\.1)[:/]/.test(process.env.DATABASE_URL);
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5, ssl: local ? false : { rejectUnauthorized: false } });
  store = {
    async init() {
      const { rows } = await pool.query("SELECT to_regclass('public.crm_registros') AS t");
      if (rows[0].t) return; // tabela já criada (no Supabase ela vem da migração)
      await pool.query(`CREATE TABLE crm_registros (
        colecao TEXT NOT NULL, id TEXT NOT NULL, dados JSONB NOT NULL,
        atualizado TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (colecao, id))`);
      // Bloqueia o acesso pela API pública do Supabase: só o servidor do CRM lê e grava.
      await pool.query('ALTER TABLE crm_registros ENABLE ROW LEVEL SECURITY');
    },
    async list(c) {
      const { rows } = await pool.query('SELECT id, dados FROM public.crm_registros WHERE colecao=$1', [c]);
      return rows.map(r => ({ ...r.dados, id: r.id }));
    },
    async put(c, id, d) {
      await pool.query(`INSERT INTO public.crm_registros (colecao, id, dados) VALUES ($1,$2,$3)
        ON CONFLICT (colecao, id) DO UPDATE SET dados=EXCLUDED.dados, atualizado=now()`, [c, id, d]);
    },
    async get(c, id) {
      const { rows } = await pool.query('SELECT dados FROM public.crm_registros WHERE colecao=$1 AND id=$2', [c, id]);
      return rows[0] ? rows[0].dados : null;
    },
    async del(c, id) { await pool.query('DELETE FROM public.crm_registros WHERE colecao=$1 AND id=$2', [c, id]); }
  };
  console.log('[db] usando Postgres (Supabase)');
} else {
  const file = path.join(__dirname, 'data', 'db.json');
  let mem = {};
  const persist = () => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, JSON.stringify(mem, null, 2)); };
  store = {
    async init() { try { mem = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { mem = {}; } COLECOES.forEach(c => mem[c] ||= {}); },
    async list(c) { return Object.entries(mem[c] ||= {}).map(([id, d]) => ({ ...d, id })); },
    async put(c, id, d) { (mem[c] ||= {})[id] = d; persist(); },
    async get(c, id) { return (mem[c] || {})[id] || null; },
    async del(c, id) { if (mem[c]) delete mem[c][id]; persist(); }
  };
  console.log('[db] DATABASE_URL não definido — usando arquivo data/db.json (apenas para testes)');
}

/* ---------- sessão (cookie assinado) ---------- */
const sign = v => crypto.createHmac('sha256', SECRET).update(v).digest('base64url');
const makeToken = user => { const p = Buffer.from(JSON.stringify({ u: user, exp: Date.now() + 7 * 864e5 })).toString('base64url'); return p + '.' + sign(p); };
function readToken(req) {
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)crm_sessao=([^;]+)/);
  if (!m) return null;
  const [p, s] = m[1].split('.');
  if (!p || !s) return null;
  const a = Buffer.from(sign(p)), b = Buffer.from(s);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const d = JSON.parse(Buffer.from(p, 'base64url').toString()); return d.exp > Date.now() ? d : null; } catch { return null; }
}
const safeEq = (x, y) => { const a = crypto.createHash('sha256').update(String(x)).digest(), b = crypto.createHash('sha256').update(String(y)).digest(); return crypto.timingSafeEqual(a, b); };

/* ---------- app ---------- */
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '200kb' }));
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'same-origin' }); next(); });

const tentativas = new Map();
app.post('/api/login', (req, res) => {
  const ip = req.ip, t = tentativas.get(ip) || { n: 0, ate: 0 };
  if (t.ate > Date.now()) return res.status(429).json({ erro: 'Muitas tentativas. Aguarde alguns minutos.' });
  const { senha } = req.body || {};
  const usuario = String((req.body || {}).usuario || '').trim().toLowerCase();
  const certa = USUARIOS.get(usuario);
  if (safeEq(senha, certa ?? crypto.randomBytes(16).toString('hex')) && certa) {
    tentativas.delete(ip);
    res.cookie('crm_sessao', makeToken(usuario), { httpOnly: true, sameSite: 'lax', secure: req.secure, maxAge: 7 * 864e5 });
    return res.json({ ok: true, usuario });
  }
  t.n++; if (t.n >= 5) { t.ate = Date.now() + 10 * 60e3; t.n = 0; } tentativas.set(ip, t);
  res.status(401).json({ erro: 'Usuário ou senha incorretos.' });
});
app.post('/api/logout', (req, res) => { res.clearCookie('crm_sessao'); res.json({ ok: true }); });
app.get('/api/sessao', (req, res) => { const s = readToken(req); res.json(s ? { ok: true, usuario: s.u } : { ok: false }); });

const auth = (req, res, next) => { const s = readToken(req); if (!s) return res.status(401).json({ erro: 'Faça login.' }); req.usuario = s.u; next(); };
const col = (req, res, next) => COLECOES.includes(req.params.col) ? next() : next('route');
const limpa = b => { const o = {}; for (const [k, v] of Object.entries(b || {})) if (k !== 'id' && /^[a-z_]{1,30}$/i.test(k) && ['string', 'number', 'boolean'].includes(typeof v)) o[k] = typeof v === 'string' ? v.slice(0, 5000) : v; return o; };

app.get('/api/tudo', auth, async (req, res, next) => {
  try { await google.pullSeVencido(); const out = {}; for (const c of COLECOES) out[c] = await store.list(c); res.json(out); } catch (e) { next(e); }
});
app.post('/api/:col', auth, col, async (req, res, next) => {
  try { const id = crypto.randomUUID(); let d = { ...limpa(req.body), criado: new Date().toISOString(), atualizado: new Date().toISOString(), por: req.usuario };
    if (req.params.col === 'eventos') d = await google.push(d);
    await store.put(req.params.col, id, d); res.json({ ...d, id }); } catch (e) { next(e); }
});
app.put('/api/:col/:id', auth, col, async (req, res, next) => {
  try { const atual = await store.get(req.params.col, req.params.id); if (!atual) return res.status(404).json({ erro: 'Registro não encontrado.' });
    let d = { ...atual, ...limpa(req.body), atualizado: new Date().toISOString(), por: req.usuario };
    if (req.params.col === 'eventos') d = await google.push(d);
    await store.put(req.params.col, req.params.id, d); res.json({ ...d, id: req.params.id }); } catch (e) { next(e); }
});
app.delete('/api/:col/:id', auth, col, async (req, res, next) => {
  try { if (req.params.col === 'eventos') { const a = await store.get('eventos', req.params.id); if (a && a.gid) await google.remove(a.gid); }
    await store.del(req.params.col, req.params.id); res.json({ ok: true }); } catch (e) { next(e); }
});

/* ---------- entrada de formulários do site ---------- */
// O receptor do site (api/lead.php) repassa cada envio para cá, servidor a servidor,
// com "Authorization: Bearer FORM_TOKEN". O assunto já vem classificado pelo site.
const FORM_TOKEN = process.env.FORM_TOKEN || '';
const pick = (o, re) => { for (const [k, v] of Object.entries(o)) if (re.test(k) && String(v).trim()) return String(v).trim(); return ''; };
const BASE = ['assunto','nome','name','empresa','email','telefone','whatsapp','mensagem','pagina','recebido_em','ip','id','website'];
async function salvarPedido(b) {
  const str = (v, n = 3000) => String(v ?? '').slice(0, n);
  const campos = {};
  for (const [k, v] of Object.entries(b || {}).slice(0, 60)) { if (/^[a-z0-9_]{1,40}$/i.test(k) && !BASE.includes(k) && String(v ?? '').trim()) campos[k] = str(v); }
  let pagina = str(b.pagina, 500), caminho = '', site = '';
  try { const u = new URL(pagina); site = u.hostname.replace(/^www\./, ''); caminho = (u.pathname.replace(/\/$/, '') || '/') ; } catch {}
  const agora = new Date().toISOString();
  const d = {
    assunto: str(b.assunto, 120) || 'Contato geral', nome: str(b.nome || b.name, 200), email: str(b.email, 200),
    telefone: str(b.telefone || b.whatsapp || pick(b, /fone|celular|phone/i), 60), empresa: str(b.empresa, 200),
    mensagem: str(b.mensagem || pick(b, /mensag|coment|descri|objetivo/i)), pagina, site, caminho,
    status: 'Novo', campos, recebido: str(b.recebido_em, 40) || agora, ref_site: str(b.id, 40),
    criado: agora, atualizado: agora, por: 'formulário do site'
  };
  const id = d.ref_site ? 'site-' + d.ref_site.replace(/[^a-z0-9]/gi, '') : crypto.randomUUID();
  if (d.ref_site && await store.get('pedidos', id)) return { id, duplicado: true };
  await store.put('pedidos', id, d);
  return { id };
}
app.post('/api/entrada/formulario', async (req, res, next) => {
  try {
    const t = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!FORM_TOKEN || !t || !safeEq(t, FORM_TOKEN)) return res.status(401).json({ erro: 'Chave inválida.' });
    const b = req.body;
    if (!b || typeof b !== 'object' || Array.isArray(b)) return res.status(400).json({ erro: 'Formato inválido.' });
    if (String(b.website || '').trim()) return res.json({ ok: true });
    res.json({ ok: true, ...(await salvarPedido(b)) });
  } catch (e) { next(e); }
});

/* ---------- importação de contatos (celular .vcf, Google/LinkedIn/Outlook .csv) ---------- */
const normTel = t => String(t || '').replace(/\D/g, '').replace(/^0+/, '');
app.post('/api/importar/contatos', auth, express.json({ limit: '5mb' }), async (req, res, next) => {
  try {
    const lista = Array.isArray(req.body?.contatos) ? req.body.contatos.slice(0, 3000) : null;
    if (!lista) return res.status(400).json({ erro: 'Envie a lista de contatos.' });
    const origem = String(req.body.origem || 'Outro').slice(0, 40), criarEmpresas = req.body.criarEmpresas !== false;
    const contatos = await store.list('contatos'), empresas = await store.list('empresas');
    const porEmail = new Set(contatos.map(c => String(c.email || '').toLowerCase()).filter(Boolean));
    const porTel = new Set(contatos.map(c => normTel(c.telefone)).filter(t => t.length >= 8).map(t => t.slice(-9)));
    const porNome = new Set(contatos.map(c => String(c.nome || '').trim().toLowerCase()).filter(Boolean));
    const emp = new Map(empresas.map(e => [String(e.nome || '').trim().toLowerCase(), e.id]));
    const str = (v, n = 300) => String(v ?? '').trim().slice(0, n);
    let criados = 0, duplicados = 0, empresasCriadas = 0, ignorados = 0; const agora = new Date().toISOString();
    for (const c of lista) {
      const nome = str(c.nome, 200), email = str(c.email, 200).toLowerCase(), tel = str(c.telefone, 60), t9 = normTel(tel).slice(-9);
      if (!nome && !email && !tel) { ignorados++; continue; }
      if ((email && porEmail.has(email)) || (t9.length >= 8 && porTel.has(t9)) || (!email && !tel && porNome.has(nome.toLowerCase()))) { duplicados++; continue; }
      let empresaId = '';
      const en = str(c.empresa, 200);
      if (en) { const k = en.toLowerCase(); if (emp.has(k)) empresaId = emp.get(k); else if (criarEmpresas) { empresaId = crypto.randomUUID(); await store.put('empresas', empresaId, { nome: en, notas: 'Criada na importação de contatos (' + origem + ')', criado: agora, atualizado: agora, por: req.usuario }); emp.set(k, empresaId); empresasCriadas++; } }
      const d = { nome: nome || email || tel, cargo: str(c.cargo, 200), empresa: empresaId, email, telefone: tel, pais: str(c.pais, 60), redes: str(c.redes, 500),
        origem, notas: str(c.notas, 2000) || (!empresaId && en ? 'Empresa: ' + en : ''), criado: agora, atualizado: agora, por: req.usuario + ' (importação)' };
      await store.put('contatos', crypto.randomUUID(), d); criados++;
      if (email) porEmail.add(email); if (t9.length >= 8) porTel.add(t9); porNome.add(d.nome.toLowerCase());
    }
    res.json({ ok: true, criados, duplicados, empresasCriadas, ignorados });
  } catch (e) { next(e); }
});

/* ---------- Google Agenda (sincronização nos dois sentidos) ---------- */
// Variáveis: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, PUBLIC_URL (ex.: https://crm.angolabrasil.org.br),
// GOOGLE_CALENDAR_ID (opcional; padrão "primary"). O token da conta fica no banco (config/google).
const TZ = 'America/Sao_Paulo';
const google = (() => {
  const CID = process.env.GOOGLE_CLIENT_ID, CSEC = process.env.GOOGLE_CLIENT_SECRET;
  const CAL = encodeURIComponent(process.env.GOOGLE_CALENDAR_ID || 'primary');
  const URLP = (process.env.PUBLIC_URL || 'https://crm.angolabrasil.org.br').replace(/\/$/, '');
  const REDIRECT = URLP + '/api/google/retorno';
  let cache = { token: null, exp: 0 }, ultimo = 0, rodando = null;
  const configurado = () => !!(CID && CSEC);
  const conf = async () => (await store.get('config', 'google')) || null;
  async function token() {
    const c = await conf(); if (!configurado() || !c || !c.refresh_token) return null;
    if (cache.token && cache.exp > Date.now() + 60e3) return cache.token;
    const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: CID, client_secret: CSEC, refresh_token: c.refresh_token, grant_type: 'refresh_token' }) });
    const j = await r.json(); if (!r.ok) { console.error('[google] token', j.error); if (j.error === 'invalid_grant') await store.put('config', 'google', { ...c, refresh_token: null, erro: 'Acesso revogado — conecte de novo.' }); return null; }
    cache = { token: j.access_token, exp: Date.now() + j.expires_in * 1000 }; return cache.token;
  }
  async function gapi(method, p, body) {
    const t = await token(); if (!t) return null;
    const r = await fetch('https://www.googleapis.com/calendar/v3/calendars/' + CAL + p, { method, headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    if (r.status === 204) return {}; const j = await r.json().catch(() => ({})); if (!r.ok) { const e = new Error('Google ' + r.status + ': ' + (j.error?.message || '')); e.status = r.status; throw e; } return j;
  }
  const addDia = d => { const x = new Date(d + 'T12:00:00Z'); x.setUTCDate(x.getUTCDate() + 1); return x.toISOString().slice(0, 10); };
  const mais1h = h => { const [a, b] = h.split(':').map(Number); const m = Math.min(a * 60 + b + 60, 23 * 60 + 59); return String(Math.floor(m / 60)).padStart(2, '0') + ':' + String(m % 60).padStart(2, '0'); };
  const emails = t => [...new Set(String(t || '').toLowerCase().match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/g) || [])].slice(0, 50);
  const RESP = { accepted: 'Confirmou', declined: 'Recusou', tentative: 'Talvez', needsAction: 'Aguardando' };
  function paraGoogle(e) {
    const ehMeet = /meet\.google\.com/.test(e.link || '');
    const desc = [e.notas, e.link && !ehMeet && 'Link: ' + e.link, e.formato && 'Formato: ' + e.formato, 'Criado no CRM da Câmara de Comércio Angola Brasil'].filter(Boolean).join('\n');
    const ev = { summary: e.titulo || 'Compromisso', location: e.local || '', description: desc };
    if (e.hora) { ev.start = { dateTime: e.data + 'T' + e.hora + ':00', timeZone: TZ }; ev.end = { dateTime: e.data + 'T' + (e.fim && e.fim > e.hora ? e.fim : mais1h(e.hora)) + ':00', timeZone: TZ }; }
    else { ev.start = { date: e.data }; ev.end = { date: addDia(e.data) }; }
    const conv = emails(e.convidados); if (conv.length || e.gid) ev.attendees = conv.map(email => ({ email }));
    if (e.meet && !ehMeet) ev.conferenceData = { createRequest: { requestId: crypto.randomUUID(), conferenceSolutionKey: { type: 'hangoutsMeet' } } };
    return ev;
  }
  const fmt = new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  function local(dt) { const p = Object.fromEntries(fmt.formatToParts(new Date(dt)).map(x => [x.type, x.value])); return { data: `${p.year}-${p.month}-${p.day}`, hora: `${p.hour}:${p.minute}` }; }
  function doGoogle(g) {
    const ini = g.start?.dateTime ? local(g.start.dateTime) : { data: g.start?.date || '', hora: '' };
    const fim = g.end?.dateTime ? local(g.end.dateTime).hora : '';
    const desc = String(g.description || '').replace(/\nCriado no CRM da Câmara de Comércio Angola Brasil$/, '').replace(/^Criado no CRM da Câmara de Comércio Angola Brasil$/, '');
    const link = g.hangoutLink || (g.conferenceData?.entryPoints || []).find(p => p.entryPointType === 'video')?.uri || (desc.match(/Link: (https?:\/\/\S+)/) || [])[1] || '';
    const att = (g.attendees || []).filter(a => !a.self && !a.resource);
    const convidados = att.map(a => a.email).join(', ');
    const respostas = att.map(a => a.email + ': ' + (RESP[a.responseStatus] || 'Aguardando')).join('\n');
    return { convidados, respostas, titulo: String(g.summary || '(sem título)').slice(0, 300), data: ini.data, hora: ini.hora, fim, local: String(g.location || '').slice(0, 300),
      link: link.slice(0, 500), ...(g.hangoutLink ? { meet: true } : {}), notas: desc.replace(/\n?Link: https?:\/\/\S+/, '').replace(/\n?Formato: .*/, '').trim().slice(0, 3000), gid: g.id };
  }
  async function push(e) {
    if (!e.data) return e;
    try { if (!(await token())) return e;
      const body = paraGoogle(e);
      const cv = '?sendUpdates=all' + (body.conferenceData ? '&conferenceDataVersion=1' : '');
      const g = e.gid ? await gapi('PATCH', '/events/' + encodeURIComponent(e.gid) + cv, body).catch(async err => { if (err.status === 404 || err.status === 410) return gapi('POST', '/events' + cv, body); throw err; }) : await gapi('POST', '/events' + cv, body);
      if (!g || !g.id) return e;
      const meet = g.hangoutLink || (g.conferenceData?.entryPoints || []).find(p => p.entryPointType === 'video')?.uri || '';
      const att = (g.attendees || []).filter(a => !a.self && !a.resource);
      return { ...e, gid: g.id, google: 'ok', convidados: att.map(a => a.email).join(', '), respostas: att.map(a => a.email + ': ' + (RESP[a.responseStatus] || 'Aguardando')).join('\n'), ...(meet ? { link: meet, meet: true } : {}) };
    } catch (err) { console.error('[google] push', err.message); return { ...e, google: 'erro' }; }
  }
  async function remove(gid) { try { if (await token()) await gapi('DELETE', '/events/' + encodeURIComponent(gid) + '?sendUpdates=all'); } catch (err) { if (err.status !== 404 && err.status !== 410) console.error('[google] remove', err.message); } }
  async function pull() {
    const c = await conf(); if (!c || !c.refresh_token || !(await token())) return;
    const lista = await store.list('eventos'); const porGid = new Map(lista.filter(e => e.gid).map(e => [e.gid, e]));
    let pageToken = '', syncToken = c.syncToken || '', novoSync = '';
    do {
      const q = new URLSearchParams({ singleEvents: 'true', maxResults: '250', showDeleted: 'true' });
      if (syncToken) q.set('syncToken', syncToken); else q.set('timeMin', new Date(Date.now() - 60 * 864e5).toISOString());
      if (pageToken) q.set('pageToken', pageToken);
      let j; try { j = await gapi('GET', '/events?' + q); } catch (err) { if (err.status === 410) { await store.put('config', 'google', { ...c, syncToken: '' }); return pull(); } throw err; }
      if (!j) return;
      for (const g of j.items || []) {
        const ex = porGid.get(g.id);
        if (g.status === 'cancelled') { if (ex) await store.del('eventos', ex.id); continue; }
        const d = doGoogle(g); if (!d.data) continue;
        if (ex) { const { id, ...resto } = ex; const novo = { ...resto, ...d, tipo: resto.tipo || 'Reunião' };
          if (['titulo', 'data', 'hora', 'fim', 'local', 'link', 'notas', 'convidados', 'respostas'].some(k => (resto[k] || '') !== (novo[k] || ''))) await store.put('eventos', id, { ...novo, atualizado: new Date().toISOString(), por: 'Google Agenda' }); }
        else await store.put('eventos', 'g-' + g.id.replace(/[^a-z0-9]/gi, '').slice(0, 60), { ...d, tipo: 'Reunião', origem: 'Google Agenda', criado: new Date().toISOString(), atualizado: new Date().toISOString(), por: 'Google Agenda' });
      }
      pageToken = j.nextPageToken || ''; if (j.nextSyncToken) novoSync = j.nextSyncToken;
    } while (pageToken);
    if (novoSync) await store.put('config', 'google', { ...(await conf()), syncToken: novoSync, ultimaSinc: new Date().toISOString(), erro: null });
  }
  async function pullSeVencido() {
    if (!configurado() || Date.now() - ultimo < 60e3) return; ultimo = Date.now();
    rodando = rodando || pull().catch(e => console.error('[google] pull', e.message)).finally(() => { rodando = null; });
    await Promise.race([rodando, new Promise(r => setTimeout(r, 4000))]);
  }
  setInterval(() => { ultimo = 0; pullSeVencido(); }, 5 * 60e3).unref();
  return { configurado, conf, push, remove, pull, pullSeVencido, CID, CSEC, REDIRECT, limparCache: () => { cache = { token: null, exp: 0 }; ultimo = 0; } };
})();
app.get('/api/google/status', auth, async (req, res, next) => { try { const c = await google.conf(); res.json({ configurado: google.configurado(), conectado: !!(c && c.refresh_token), conta: c?.email || '', ultimaSinc: c?.ultimaSinc || '', erro: c?.erro || '' }); } catch (e) { next(e); } });
app.get('/api/google/conectar', auth, (req, res) => {
  if (!google.configurado()) return res.redirect('/#eventos');
  const st = Buffer.from(JSON.stringify({ u: req.usuario, exp: Date.now() + 10 * 60e3 })).toString('base64url'); const state = st + '.' + sign(st);
  res.redirect('https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({ client_id: google.CID, redirect_uri: google.REDIRECT, response_type: 'code', access_type: 'offline', prompt: 'consent', include_granted_scopes: 'true', scope: 'openid email https://www.googleapis.com/auth/calendar.events', state }));
});
app.get('/api/google/retorno', auth, async (req, res, next) => {
  try {
    if (!req.query.state || !req.query.code) return res.redirect('/#eventos'); // aberto direto, sem vir do Google
    const [st, sg] = String(req.query.state).split('.'); let ok = false; try { ok = !!(st && sg && sign(st) === sg && JSON.parse(Buffer.from(st, 'base64url')).exp > Date.now()); } catch {}
    if (!ok) return res.redirect('/#eventos');
    if (req.query.error) return res.redirect('/#eventos');
    const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ code: String(req.query.code || ''), client_id: google.CID, client_secret: google.CSEC, redirect_uri: google.REDIRECT, grant_type: 'authorization_code' }) });
    const j = await r.json(); if (!r.ok || !j.refresh_token) return res.status(400).send('O Google não devolveu a autorização. Tente de novo.');
    let email = ''; try { email = JSON.parse(Buffer.from(j.id_token.split('.')[1], 'base64url')).email || ''; } catch {}
    await store.put('config', 'google', { refresh_token: j.refresh_token, email, conectadoPor: req.usuario, conectadoEm: new Date().toISOString(), syncToken: '' });
    google.limparCache(); google.pull().catch(e => console.error('[google] primeira sinc', e.message));
    res.redirect('/#eventos');
  } catch (e) { next(e); }
});
app.post('/api/google/desconectar', auth, async (req, res, next) => { try { await store.del('config', 'google'); google.limparCache(); res.json({ ok: true }); } catch (e) { next(e); } });
app.post('/api/google/sincronizar', auth, async (req, res) => { try { await google.pull(); res.json({ ok: true }); } catch (e) { res.status(502).json({ erro: 'Falha ao sincronizar com o Google.' }); } });

/* ---------- E-mail marketing (Hostinger Reach) ---------- */
// Variáveis: HOSTINGER_API_TOKEN e REACH_PROFILE (UUID do perfil do Reach).
app.get('/api/reach/status', auth, (req, res) => res.json({ configurado: !!(process.env.HOSTINGER_API_TOKEN && process.env.REACH_PROFILE) }));
app.post('/api/reach/:col/:id', auth, async (req, res, next) => {
  try {
    if (!['contatos', 'pedidos'].includes(req.params.col)) return res.status(404).json({ erro: 'Coleção inválida.' });
    if (!process.env.HOSTINGER_API_TOKEN || !process.env.REACH_PROFILE) return res.status(400).json({ erro: 'E-mail marketing ainda não configurado (ative o Hostinger Reach).' });
    const x = await store.get(req.params.col, req.params.id); if (!x) return res.status(404).json({ erro: 'Registro não encontrado.' });
    if (!x.email) return res.status(400).json({ erro: 'Este registro não tem e-mail.' });
    const partes = String(x.nome || '').trim().split(/\s+/); const tel = String(x.telefone || '').replace(/[^\d+]/g, '');
    const body = { email: x.email, name: partes[0] || '', surname: partes.slice(1).join(' '), note: ('CRM: ' + (x.assunto || x.cargo || req.params.col)).slice(0, 75) };
    if (/^\+\d{7,15}$/.test(tel)) body.phone = tel;
    const r = await fetch('https://developers.hostinger.com/api/reach/v1/profiles/' + encodeURIComponent(process.env.REACH_PROFILE) + '/contacts', { method: 'POST',
      headers: { Authorization: 'Bearer ' + process.env.HOSTINGER_API_TOKEN, 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) { const t = await r.text(); console.error('[reach]', r.status, t.slice(0, 300)); return res.status(502).json({ erro: 'O Reach recusou o contato (' + r.status + ').' }); }
    const d = { ...x, reach: new Date().toISOString() }; delete d.id; await store.put(req.params.col, req.params.id, d);
    res.json({ ok: true, reach: d.reach });
  } catch (e) { next(e); }
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (req, res) => res.send('ok'));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ erro: 'Erro no servidor.' }); });

store.init().then(() => app.listen(PORT, () => console.log(`CRM rodando na porta ${PORT}`)))
  .catch(e => { console.error('Falha ao iniciar o banco:', e.message); process.exit(1); });
