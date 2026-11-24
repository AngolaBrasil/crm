// CRM — Câmara de Comércio Angola Brasil
// Servidor Express: API REST + login + arquivos estáticos.
// Armazenamento: MySQL (Hostinger) quando DB_HOST estiver definido; senão, arquivo JSON local.
require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const COLECOES = ['empresas', 'contatos', 'oportunidades', 'eventos'];
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || '';
if (!ADMIN_PASS) console.warn('[aviso] ADMIN_PASS não definido — defina nas variáveis de ambiente antes de publicar.');
if (!process.env.SESSION_SECRET) console.warn('[aviso] SESSION_SECRET não definido — sessões expiram a cada reinício.');

/* ---------- armazenamento ---------- */
let store;
if (process.env.DB_HOST) {
  const mysql = require('mysql2/promise');
  const pool = mysql.createPool({
    host: process.env.DB_HOST, port: +(process.env.DB_PORT || 3306),
    user: process.env.DB_USER, password: process.env.DB_PASSWORD, database: process.env.DB_NAME,
    waitForConnections: true, connectionLimit: 5, charset: 'utf8mb4'
  });
  store = {
    async init() {
      await pool.query(`CREATE TABLE IF NOT EXISTS registros (
        id VARCHAR(40) NOT NULL, colecao VARCHAR(30) NOT NULL, dados LONGTEXT NOT NULL,
        atualizado DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (colecao, id)) DEFAULT CHARSET=utf8mb4`);
    },
    async list(c) {
      const [rows] = await pool.query('SELECT id, dados FROM registros WHERE colecao=?', [c]);
      return rows.map(r => ({ ...JSON.parse(r.dados), id: r.id }));
    },
    async put(c, id, d) {
      await pool.query('INSERT INTO registros (id, colecao, dados) VALUES (?,?,?) ON DUPLICATE KEY UPDATE dados=VALUES(dados)', [id, c, JSON.stringify(d)]);
    },
    async get(c, id) {
      const [rows] = await pool.query('SELECT dados FROM registros WHERE colecao=? AND id=?', [c, id]);
      return rows[0] ? JSON.parse(rows[0].dados) : null;
    },
    async del(c, id) { await pool.query('DELETE FROM registros WHERE colecao=? AND id=?', [c, id]); }
  };
  console.log('[db] usando MySQL em', process.env.DB_HOST);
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
  console.log('[db] DB_HOST não definido — usando arquivo data/db.json (apenas para testes)');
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
  const { usuario, senha } = req.body || {};
  if (ADMIN_PASS && safeEq(usuario, ADMIN_USER) && safeEq(senha, ADMIN_PASS)) {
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

app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (req, res) => res.send('ok'));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ erro: 'Erro no servidor.' }); });

store.init().then(() => app.listen(PORT, () => console.log(`CRM rodando na porta ${PORT}`)))
  .catch(e => { console.error('Falha ao iniciar o banco:', e.message); process.exit(1); });
