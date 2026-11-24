// Cadastra os dados de exemplo do mockup (empresas, oportunidades e eventos).
// Uso: npm run seed  — com o servidor rodando e ADMIN_USER/ADMIN_PASS no .env
// Opcional: CRM_URL=https://seu-dominio npm run seed
require('dotenv').config();
const BASE = process.env.CRM_URL || `http://localhost:${process.env.PORT || 3000}`;

(async () => {
  const login = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ usuario: process.env.ADMIN_USER, senha: process.env.ADMIN_PASS }) });
  if (!login.ok) throw new Error('Login falhou: ' + (await login.text()));
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const post = async (c, d) => (await fetch(`${BASE}/api/${c}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify(d) })).json();

  const emp = {};
  for (const e of [
    { nome: 'Standard Bank Angola', pais: 'Angola', setor: 'Banca', parceiro: true },
    { nome: 'Flyexpresso', pais: 'Angola', setor: 'Turismo & Mobilidade', parceiro: true },
    { nome: 'Grupo Joel & Filhos', pais: 'Angola', setor: 'Oil & Gas', parceiro: true },
    { nome: 'BAI', pais: 'Angola', setor: 'Banca', parceiro: true },
    { nome: 'Nipponflex', pais: 'Brasil', setor: 'Bem-estar', parceiro: true }
  ]) emp[e.nome] = (await post('empresas', e)).id;

  for (const o of [
    { titulo: 'Parceria Estratégica — Turismo & Mobilidade', empresa: emp['Flyexpresso'], etapa: 'Negociação', prioridade: 'Alta' },
    { titulo: '4 Websites Corporativos', empresa: emp['Grupo Joel & Filhos'], etapa: 'Proposta', prioridade: 'Média' },
    { titulo: 'Banco Oficial das Missões', empresa: emp['Standard Bank Angola'], etapa: 'Qualificação', prioridade: 'Alta' }
  ]) await post('oportunidades', o);

  for (const ev of [
    { titulo: 'Fórum Lusófono de Estudantes de Direito', data: '2026-12-05', hora: '20:00', formato: 'Online', local: 'Zoom (horário de Moçambique)' },
    { titulo: 'Roda de Negócios — Edição Angola–Brasil', data: '2026-12-12', hora: '19:00', formato: 'Online', local: 'YouTube' },
    { titulo: 'Parcelog 2027', data: '2027-01-15', formato: 'Presencial', local: 'São Paulo – SP' }
  ]) await post('eventos', ev);

  console.log('Dados de exemplo cadastrados.');
})().catch(e => { console.error(e.message); process.exit(1); });
