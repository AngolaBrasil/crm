// CRM — Câmara de Comércio Angola Brasil
// Servidor Express: API REST + login + arquivos estáticos.
// Armazenamento: Supabase/Postgres quando DATABASE_URL estiver definido; senão, arquivo JSON local (testes).
require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const COLECOES = ['empresas', 'contatos', 'oportunidades', 'eventos', 'pedidos'];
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
    async list(c) { return Object.entries(mem[c]).map(([id, d]) => ({ ...d, id })); },
    async put(c, id, d) { mem[c][id] = d; persist(); },
    async get(c, id) { return mem[c][id] || null; },
    async del(c, id) { delete mem[c][id]; persist(); }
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
const col = (req, res, next) => COLECOES.includes(req.params.col) ? next() : res.status(404).json({ erro: 'Coleção inválida.' });
const limpa = b => { const o = {}; for (const [k, v] of Object.entries(b || {})) if (k !== 'id' && /^[a-z_]{1,30}$/i.test(k) && ['string', 'number', 'boolean'].includes(typeof v)) o[k] = typeof v === 'string' ? v.slice(0, 5000) : v; return o; };

app.get('/api/tudo', auth, async (req, res, next) => {
  try { const out = {}; for (const c of COLECOES) out[c] = await store.list(c); res.json(out); } catch (e) { next(e); }
});
app.post('/api/:col', auth, col, async (req, res, next) => {
  try { const id = crypto.randomUUID(); const d = { ...limpa(req.body), criado: new Date().toISOString(), atualizado: new Date().toISOString(), por: req.usuario }; await store.put(req.params.col, id, d); res.json({ ...d, id }); } catch (e) { next(e); }
});
app.put('/api/:col/:id', auth, col, async (req, res, next) => {
  try { const atual = await store.get(req.params.col, req.params.id); if (!atual) return res.status(404).json({ erro: 'Registro não encontrado.' });
    const d = { ...atual, ...limpa(req.body), atualizado: new Date().toISOString(), por: req.usuario }; await store.put(req.params.col, req.params.id, d); res.json({ ...d, id: req.params.id }); } catch (e) { next(e); }
});
app.delete('/api/:col/:id', auth, col, async (req, res, next) => {
  try { await store.del(req.params.col, req.params.id); res.json({ ok: true }); } catch (e) { next(e); }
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

app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (req, res) => res.send('ok'));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ erro: 'Erro no servidor.' }); });

store.init().then(() => app.listen(PORT, () => console.log(`CRM rodando na porta ${PORT}`)))
  .catch(e => { console.error('Falha ao iniciar o banco:', e.message); process.exit(1); });
