# CRM — Câmara de Comércio Angola Brasil

CRM web da Câmara de Comércio Angola Brasil: painel, empresas, contatos, funil de oportunidades (kanban) e eventos, com login da equipe.

- **Back-end:** Node.js 18+ com Express
- **Banco:** Supabase (Postgres), via `DATABASE_URL`. Sem ela, usa `data/db.json` — só para testes locais.
- **Front-end:** `public/index.html` (HTML/CSS/JS, sem build)

## Rodar localmente

```bash
npm install
cp .env.example .env     # preencha ADMIN_PASS e SESSION_SECRET
npm start                # http://localhost:3000
npm run seed             # (opcional) cadastra os dados de exemplo do mockup
```

## Publicar na Hostinger (Node.js + GitHub)

1. **Crie o banco no Supabase** — em supabase.com crie um projeto (região São Paulo), depois *Project Settings → Database → Connection string → URI*, opção **Session pooler**, e troque `[YOUR-PASSWORD]` pela senha do banco. A tabela `crm_registros` é criada sozinha na primeira execução, com RLS ativado (a API pública do Supabase não acessa os dados; só o servidor do CRM).
2. **Crie o app Node.js** — hPanel → *Websites → Add Website → Node.js Web App* → conecte o GitHub e escolha este repositório e a branch `main`. (Disponível nos planos Business Web Hosting e Cloud.)
3. **Configurações de build**
   - Versão do Node: 20 ou 22
   - Comando de instalação: `npm install`
   - Arquivo de entrada / comando de início: `server.js` / `npm start`
4. **Variáveis de ambiente** (na mesma tela): copie as chaves de `.env.example` com os valores reais:
   `ADMIN_USER`, `ADMIN_PASS`, `SESSION_SECRET` e `DATABASE_URL`.
   Dá para usar *Import from .env file* com um `.env` preenchido no seu computador. Não defina `PORT` — a Hostinger define sozinha.
5. **Publique** e aponte o domínio ou subdomínio (por exemplo `crm.angolabrasil.org.br`) para o app. Ative o SSL.
6. **Dados de exemplo (opcional):** no seu computador, `CRM_URL=https://crm.seudominio ADMIN_USER=... ADMIN_PASS=... npm run seed`.

Cada `git push` na branch `main` gera uma nova publicação automática.

## Segurança

- Nunca suba o arquivo `.env` (já está no `.gitignore`).
- Use uma senha forte em `ADMIN_PASS` e um texto aleatório longo em `SESSION_SECRET` (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`).
- Após 5 senhas erradas, o IP fica bloqueado por 10 minutos.

## API

Todas as rotas exigem login (cookie `crm_sessao`), exceto `/api/login` e `/health`.

| Método | Rota | Uso |
|---|---|---|
| POST | `/api/login` | `{ usuario, senha }` |
| POST | `/api/logout` | encerra a sessão |
| GET | `/api/tudo` | todas as coleções |
| POST | `/api/:colecao` | cria (`empresas`, `contatos`, `oportunidades`, `eventos`) |
| PUT | `/api/:colecao/:id` | atualiza |
| DELETE | `/api/:colecao/:id` | exclui |

## Pedidos dos formulários do site

O receptor do site (`api/lead.php`, no repositório do site) envia cada formulário ao CRM em
`POST /api/entrada/formulario`, com o cabeçalho `Authorization: Bearer <FORM_TOKEN>`.
O CRM guarda o pedido com assunto, página de origem, campos e status (Novo, Em atendimento,
Respondido, Convertido, Arquivado). "Converter em contato" cria o contato e a empresa.

- Variável no CRM: `FORM_TOKEN` (texto aleatório longo).
- No site: arquivo `ccab-config.php` um nível acima de `public_html`:
  `<?php return ['crm_webhook'=>'https://crm.angolabrasil.org.br/api/entrada/formulario','crm_token'=>'<FORM_TOKEN>'];`

## Usuários

`ADMIN_USER`/`ADMIN_PASS` e, para mais pessoas, `USERS="eduardo:senha,maria:senha"` (separe por vírgula).

## Agenda com Google Agenda (sincronização nos dois sentidos)

1. Em console.cloud.google.com crie um projeto, ative a **Google Calendar API** e configure a tela de consentimento OAuth (tipo Externo, em produção ou com seu e-mail como testador).
2. Em *Credenciais → Criar credencial → ID do cliente OAuth → Aplicativo da Web*, adicione o URI de redirecionamento autorizado:
   `https://crm.angolabrasil.org.br/api/google/retorno`
3. Cadastre no CRM (Hostinger): `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` e, se quiser outra agenda que não a principal, `GOOGLE_CALENDAR_ID`.
4. No CRM, abra **Agenda → Conectar Google Agenda** e autorize. Compromissos criados no CRM vão para o Google; os do Google aparecem no CRM (sincroniza a cada 5 minutos e ao abrir o CRM).

## E-mail marketing (Hostinger Reach)

Com o Reach ativo, cadastre `HOSTINGER_API_TOKEN` (hPanel → Perfil → API) e `REACH_PROFILE` (UUID do perfil do Reach).
O botão "Enviar para e-mail marketing" aparece em cada contato e pedido; só vai quem você marcar.
