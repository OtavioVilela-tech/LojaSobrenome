import { DurableObject } from 'cloudflare:workers';

const COOKIE = 'sid';
const SESSION_MS = 12 * 60 * 60 * 1000;
const SESSION_SECONDS = SESSION_MS / 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const hex = (bytes) => Array.from(new Uint8Array(bytes), (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (value) => Uint8Array.from(value.match(/.{2}/g) || [], (x) => parseInt(x, 16));
const sha256 = async (value) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));

async function hashSenha(senha) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(senha), 'PBKDF2', false, ['deriveBits']);
  const hash = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return `pbkdf2$100000$${hex(salt)}$${hex(hash)}`;
}

async function conferirSenha(senha, armazenado) {
  const [alg, roundsText, saltText, hashText] = String(armazenado).split('$');
  if (alg !== 'pbkdf2' || !/^\d+$/.test(roundsText) || !saltText || !hashText) return false;
  const rounds = Math.max(100000, Math.min(Number(roundsText), 1000000));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(senha), 'PBKDF2', false, ['deriveBits']);
  const out = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: fromHex(saltText), iterations: rounds, hash: 'SHA-256' }, key, 256));
  const expected = fromHex(hashText);
  if (expected.length !== out.length) return false;
  let diff = 0;
  for (let i = 0; i < out.length; i++) diff |= out[i] ^ expected[i];
  return diff === 0;
}

function cookies(request) {
  const out = {};
  for (const part of (request.headers.get('cookie') || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: {
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', ...headers,
  }});
}

function texto(valor, campo, { max = 80, obrigatorio = false } = {}) {
  const v = String(valor ?? '').trim();
  if (obrigatorio && !v) throw new HttpError(400, `Informe ${campo}.`);
  if (v.length > max) throw new HttpError(400, `${campo} muito longo (máx. ${max}).`);
  return v;
}
function inteiro(valor, campo, { min = 0 } = {}) {
  const n = Number(valor);
  if (!Number.isInteger(n) || n < min) throw new HttpError(400, `${campo} deve ser um número inteiro ≥ ${min}.`);
  return n;
}
function dinheiro(valor, campo) {
  const n = Number(String(valor ?? 0).replace(',', '.'));
  if (!Number.isFinite(n) || n < 0) throw new HttpError(400, `${campo} deve ser um valor ≥ 0.`);
  return Math.round(n * 100) / 100;
}
function validarProduto(b) {
  return {
    nome: texto(b.nome, 'o nome', { obrigatorio: true, max: 120 }),
    categoria: texto(b.categoria, 'a categoria', { max: 60 }) || 'Outros',
    tamanho: texto(b.tamanho, 'o tamanho', { max: 20 }) || 'Único',
    cor: texto(b.cor, 'a cor', { max: 40 }),
    quantidade: inteiro(b.quantidade ?? 0, 'Quantidade'),
    estoque_minimo: inteiro(b.estoque_minimo ?? 3, 'Estoque mínimo'),
    preco_custo: dinheiro(b.preco_custo, 'Preço de custo'),
    preco_venda: dinheiro(b.preco_venda, 'Preço de venda'),
  };
}

export class EstoqueDB extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.attempts = new Map();
    this.globalAttempts = { n: 0, since: Date.now() };
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT, usuario TEXT NOT NULL UNIQUE,
        senha_hash TEXT NOT NULL, criado_em TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE IF NOT EXISTS sessoes (
        token_hash TEXT PRIMARY KEY, usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
        expira_em INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS produtos (
        id INTEGER PRIMARY KEY AUTOINCREMENT, nome TEXT NOT NULL, categoria TEXT NOT NULL DEFAULT 'Outros',
        tamanho TEXT NOT NULL DEFAULT 'Único', cor TEXT NOT NULL DEFAULT '',
        quantidade INTEGER NOT NULL DEFAULT 0 CHECK (quantidade >= 0),
        estoque_minimo INTEGER NOT NULL DEFAULT 3 CHECK (estoque_minimo >= 0),
        preco_custo REAL NOT NULL DEFAULT 0 CHECK (preco_custo >= 0),
        preco_venda REAL NOT NULL DEFAULT 0 CHECK (preco_venda >= 0),
        criado_em TEXT NOT NULL DEFAULT (datetime('now')), atualizado_em TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE TABLE IF NOT EXISTS movimentacoes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        produto_id INTEGER NOT NULL REFERENCES produtos(id) ON DELETE CASCADE,
        tipo TEXT NOT NULL CHECK (tipo IN ('entrada','saida','ajuste')),
        quantidade INTEGER NOT NULL, saldo_apos INTEGER NOT NULL,
        observacao TEXT NOT NULL DEFAULT '', forma_pagamento TEXT NOT NULL DEFAULT '',
        parcelas INTEGER NOT NULL DEFAULT 0, criado_em TEXT NOT NULL DEFAULT (datetime('now'))
      );
      CREATE INDEX IF NOT EXISTS idx_mov_produto ON movimentacoes(produto_id, id DESC);
      CREATE INDEX IF NOT EXISTS idx_produtos_nome ON produtos(nome);
    `);
    const colunasMovimentacao = new Set(this.sql.exec('PRAGMA table_info(movimentacoes)').toArray().map((coluna) => coluna.name));
    if (!colunasMovimentacao.has('forma_pagamento')) this.sql.exec("ALTER TABLE movimentacoes ADD COLUMN forma_pagamento TEXT NOT NULL DEFAULT ''");
    if (!colunasMovimentacao.has('parcelas')) this.sql.exec('ALTER TABLE movimentacoes ADD COLUMN parcelas INTEGER NOT NULL DEFAULT 0');
  }

  query(sql, ...args) { return this.sql.exec(sql, ...args); }
  get(sql, ...args) { return this.query(sql, ...args).toArray()[0] || null; }
  all(sql, ...args) { return this.query(sql, ...args).toArray(); }
  run(sql, ...args) { this.query(sql, ...args); }
  transaction(fn) { return this.ctx.storage.transactionSync(fn); }
  temUsuarios() { return Number(this.get('SELECT COUNT(*) AS c FROM usuarios').c) > 0; }

  async usuarioDaSessao(request) {
    const token = cookies(request)[COOKIE];
    if (!token) return null;
    const tokenHash = await sha256(token);
    const row = this.get(`SELECT u.id, u.usuario, s.expira_em FROM sessoes s
      JOIN usuarios u ON u.id = s.usuario_id WHERE s.token_hash = ?`, tokenHash);
    if (!row) return null;
    if (row.expira_em < Date.now()) { this.run('DELETE FROM sessoes WHERE token_hash = ?', tokenHash); return null; }
    return { id: Number(row.id), usuario: row.usuario };
  }

  checarLimite(ip) {
    const now = Date.now();
    if (now - this.globalAttempts.since > LOGIN_WINDOW_MS) this.globalAttempts = { n: 0, since: now };
    if (this.attempts.size > 5000) this.attempts.clear();
    const reg = this.attempts.get(ip) || { n: 0, since: now };
    if (now - reg.since > LOGIN_WINDOW_MS) { reg.n = 0; reg.since = now; }
    this.attempts.set(ip, reg);
    if (reg.n >= 8 || this.globalAttempts.n >= 40) throw new HttpError(429, 'Muitas tentativas. Aguarde alguns minutos.');
    return reg;
  }
  registrarFalha(reg) { reg.n++; this.globalAttempts.n++; }

  async setup(request, body) {
    if (this.temUsuarios()) throw new HttpError(403, 'O sistema já foi configurado.');
    const reg = this.checarLimite(request.headers.get('cf-connecting-ip') || 'unknown');
    if (this.env.SETUP_TOKEN) {
      const a = await sha256(String(body.codigo ?? ''));
      const b = await sha256(this.env.SETUP_TOKEN);
      let diff = 0; for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
      if (diff) { this.registrarFalha(reg); throw new HttpError(403, 'Código de instalação incorreto.'); }
    }
    const usuario = texto(body.usuario, 'o usuário', { obrigatorio: true, max: 40 });
    const senha = String(body.senha ?? '');
    if (senha.length < 8) throw new HttpError(400, 'A senha precisa ter pelo menos 8 caracteres.');
    const senhaHash = await hashSenha(senha);
    let userId;
    this.transaction(() => {
      if (this.temUsuarios()) throw new HttpError(403, 'O sistema já foi configurado.');
      this.run('INSERT INTO usuarios (usuario, senha_hash) VALUES (?, ?)', usuario, senhaHash);
      userId = Number(this.get('SELECT last_insert_rowid() AS id').id);
    });
    return { body: { ok: true, usuario }, cookie: await this.criarSessao(userId) };
  }

  async criarSessao(userId) {
    const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const token = hex(tokenBytes);
    this.run('INSERT INTO sessoes (token_hash, usuario_id, expira_em) VALUES (?, ?, ?)', await sha256(token), userId, Date.now() + SESSION_MS);
    return `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_SECONDS}; Secure`;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const method = request.method;
    const path = url.pathname;
    const cookieHeaders = {};
    try {
      if (!path.startsWith('/api/')) return json({ erro: 'Não encontrado.' }, 404);
      if (method !== 'GET') {
        const origin = request.headers.get('origin');
        if (origin && new URL(origin).host !== request.headers.get('host')) throw new HttpError(403, 'Origem não permitida.');
      }
      const body = async () => {
        const reader = request.body?.getReader();
        if (!reader) return {};
        const chunks = [];
        let size = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > 65536) { await reader.cancel(); throw new HttpError(413, 'Requisição muito grande.'); }
          chunks.push(value);
        }
        const bytes = new Uint8Array(size);
        let offset = 0;
        for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
        try { return JSON.parse(new TextDecoder().decode(bytes)); } catch { throw new HttpError(400, 'JSON inválido.'); }
      };
      const user = await this.usuarioDaSessao(request);
      const needsAuth = !['/api/status', '/api/setup', '/api/login', '/api/logout'].includes(path);
      if (needsAuth && !user) throw new HttpError(401, 'Faça login para continuar.');
      let result;
      let status = 200;

      if (method === 'GET' && path === '/api/status') {
        result = { configurado: this.temUsuarios(), autenticado: !!user, usuario: user?.usuario ?? null, exige_codigo: !this.temUsuarios() && !!this.env.SETUP_TOKEN };
      } else if (method === 'POST' && path === '/api/usuarios') {
        const b = await body();
        const atual = this.get('SELECT senha_hash FROM usuarios WHERE id = ?', user.id);
        if (!atual || !await conferirSenha(String(b.senha_atual ?? ''), atual.senha_hash)) throw new HttpError(403, 'Senha atual incorreta.');
        const usuario = texto(b.usuario, 'o usuário', { obrigatorio: true, max: 40 });
        if (usuario.length < 3) throw new HttpError(400, 'O usuário precisa ter pelo menos 3 caracteres.');
        const senha = String(b.nova_senha ?? '');
        if (senha.length < 8) throw new HttpError(400, 'A senha precisa ter pelo menos 8 caracteres.');
        const senhaHash = await hashSenha(senha);
        this.run('INSERT INTO usuarios (usuario, senha_hash) VALUES (?, ?)', usuario, senhaHash);
        result = { ok: true, usuario };
        status = 201;
      } else if (method === 'POST' && path === '/api/senha') {
        const b = await body();
        const atual = this.get('SELECT senha_hash FROM usuarios WHERE id = ?', user.id);
        if (!atual || !await conferirSenha(String(b.senha_atual ?? ''), atual.senha_hash)) throw new HttpError(403, 'Senha atual incorreta.');
        const senha = String(b.nova_senha ?? '');
        if (senha.length < 8) throw new HttpError(400, 'A senha precisa ter pelo menos 8 caracteres.');
        const senhaHash = await hashSenha(senha);
        this.run('UPDATE usuarios SET senha_hash = ? WHERE id = ?', senhaHash, user.id);
        const token = cookies(request)[COOKIE];
        const tokenHash = await sha256(token);
        this.run('DELETE FROM sessoes WHERE usuario_id = ? AND token_hash != ?', user.id, tokenHash);
        result = { ok: true };
      } else if (method === 'POST' && path === '/api/setup') {
        const data = await this.setup(request, await body()); result = data.body; cookieHeaders['Set-Cookie'] = data.cookie;
      } else if (method === 'POST' && path === '/api/login') {
        const reg = this.checarLimite(request.headers.get('cf-connecting-ip') || 'unknown');
        const b = await body();
        const u = this.get('SELECT id, usuario, senha_hash FROM usuarios WHERE usuario = ?', String(b.usuario ?? '').trim());
        const ok = u ? await conferirSenha(String(b.senha ?? ''), u.senha_hash) : (await hashSenha('y'), false);
        if (!ok) { this.registrarFalha(reg); throw new HttpError(401, 'Usuário ou senha incorretos.'); }
        reg.n = 0; cookieHeaders['Set-Cookie'] = await this.criarSessao(Number(u.id)); result = { ok: true, usuario: u.usuario };
      } else if (method === 'POST' && path === '/api/logout') {
        const token = cookies(request)[COOKIE]; if (token) this.run('DELETE FROM sessoes WHERE token_hash = ?', await sha256(token));
        cookieHeaders['Set-Cookie'] = `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure`; result = { ok: true };
      } else if (method === 'GET' && path === '/api/resumo') {
        const row = this.get(`SELECT COUNT(*) AS modelos, COALESCE(SUM(quantidade),0) AS pecas,
          COALESCE(SUM(quantidade*preco_custo),0) AS valor_custo,
          COALESCE(SUM(quantidade*preco_venda),0) AS valor_venda,
          COALESCE(SUM(CASE WHEN quantidade > 0 AND quantidade <= estoque_minimo THEN 1 ELSE 0 END),0) AS estoque_baixo,
          COALESCE(SUM(CASE WHEN quantidade = 0 THEN 1 ELSE 0 END),0) AS zerados FROM produtos`);
        result = Object.fromEntries(Object.entries(row).map(([k, v]) => [k, Number(v)]));
      } else if (method === 'GET' && path === '/api/categorias') {
        result = this.all('SELECT DISTINCT categoria FROM produtos ORDER BY categoria').map((r) => r.categoria);
      } else if (method === 'GET' && path === '/api/produtos') {
        const where = [], args = [], busca = (url.searchParams.get('busca') || '').trim();
        if (busca) { const like = `%${busca.replace(/[%_]/g, '')}%`; where.push('(nome LIKE ? OR cor LIKE ? OR categoria LIKE ?)'); args.push(like, like, like); }
        if (url.searchParams.get('categoria')) { where.push('categoria = ?'); args.push(url.searchParams.get('categoria')); }
        const sit = url.searchParams.get('situacao');
        if (sit === 'baixo') where.push('quantidade > 0 AND quantidade <= estoque_minimo');
        else if (sit === 'zerado') where.push('quantidade = 0'); else if (sit === 'alerta') where.push('quantidade <= estoque_minimo');
        result = this.all(`SELECT * FROM produtos ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY nome COLLATE NOCASE, tamanho`, ...args).map((r) => ({ ...r, id: Number(r.id) }));
      } else if (method === 'GET' && path === '/api/movimentacoes') {
        const limit = Math.min(Math.max(Number(url.searchParams.get('limite')) || 30, 1), 200), produtoId = url.searchParams.get('produto_id');
        const sql = `SELECT m.id,m.produto_id,p.nome,p.tamanho,p.cor,m.tipo,m.quantidade,m.saldo_apos,m.observacao,m.forma_pagamento,m.parcelas,m.criado_em
          FROM movimentacoes m JOIN produtos p ON p.id=m.produto_id ${produtoId ? 'WHERE m.produto_id = ?' : ''} ORDER BY m.id DESC LIMIT ?`;
        const rows = produtoId ? this.all(sql, Number(produtoId), limit) : this.all(sql, limit);
        result = rows.map((r) => ({ ...r, id: Number(r.id), produto_id: Number(r.produto_id) }));
      } else if (method === 'GET' && path === '/api/backup') {
        const data = { version: 1, exported_at: new Date().toISOString(), produtos: this.all('SELECT * FROM produtos'), movimentacoes: this.all('SELECT * FROM movimentacoes') };
        return new Response(JSON.stringify(data, null, 2), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Content-Disposition': `attachment; filename="estoque-${new Date().toISOString().slice(0, 10)}.json"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
      } else {
        const prodMatch = path.match(/^\/api\/produtos(?:\/(\d+)(?:\/(movimentar))?)?\/?$/);
        if (!prodMatch) throw new HttpError(404, 'Rota não encontrada.');
        const id = prodMatch[1] ? Number(prodMatch[1]) : null;
        const movement = prodMatch[2] === 'movimentar';
        const getProduct = (pid) => { const p = this.get('SELECT * FROM produtos WHERE id = ?', pid); if (!p) throw new HttpError(404, 'Produto não encontrado.'); return p; };
        if (method === 'POST' && !id) {
          const p = validarProduto(await body());
          this.transaction(() => {
            this.run(`INSERT INTO produtos (nome,categoria,tamanho,cor,quantidade,estoque_minimo,preco_custo,preco_venda) VALUES (?,?,?,?,?,?,?,?)`, p.nome,p.categoria,p.tamanho,p.cor,p.quantidade,p.estoque_minimo,p.preco_custo,p.preco_venda);
            const newId = Number(this.get('SELECT last_insert_rowid() AS id').id);
            if (p.quantidade > 0) this.run(`INSERT INTO movimentacoes (produto_id,tipo,quantidade,saldo_apos,observacao) VALUES (?,'entrada',?,?,'Cadastro inicial')`, newId,p.quantidade,p.quantidade);
          });
          status = 201; result = { ...getProduct(Number(this.get('SELECT last_insert_rowid() AS id').id)), id: Number(this.get('SELECT last_insert_rowid() AS id').id) };
        } else if (method === 'PUT' && id && !movement) {
          const current = getProduct(id), b = await body(), p = validarProduto({ ...b, quantidade: current.quantidade });
          this.run(`UPDATE produtos SET nome=?,categoria=?,tamanho=?,cor=?,estoque_minimo=?,preco_custo=?,preco_venda=?,atualizado_em=datetime('now') WHERE id=?`, p.nome,p.categoria,p.tamanho,p.cor,p.estoque_minimo,p.preco_custo,p.preco_venda,id);
          result = { ...getProduct(id), id };
        } else if (method === 'DELETE' && id && !movement) {
          getProduct(id); this.run('DELETE FROM produtos WHERE id = ?', id); result = { ok: true };
        } else if (method === 'POST' && id && movement) {
          const b = await body(), tipo = String(b.tipo), obs = texto(b.observacao, 'a observação', { max: 200 });
          if (!['entrada','saida','ajuste'].includes(tipo)) throw new HttpError(400, 'Tipo de movimentação inválido.');
          let next, quantity, formaPagamento = '', parcelas = 0;
          if (tipo === 'saida') {
            formaPagamento = String(b.forma_pagamento ?? '');
            if (!['dinheiro','pix','cartao_avista','parcelado'].includes(formaPagamento)) throw new HttpError(400, 'Selecione a forma de pagamento da saída.');
            if (formaPagamento === 'parcelado') {
              parcelas = inteiro(b.parcelas, 'Número de parcelas', { min: 2 });
              if (parcelas > 48) throw new HttpError(400, 'O parcelamento pode ter no máximo 48 vezes.');
            } else parcelas = 1;
          }
          this.transaction(() => {
            const p = getProduct(id);
            if (tipo === 'ajuste') { next = inteiro(b.quantidade, 'Quantidade'); quantity = next - p.quantidade; }
            else { quantity = inteiro(b.quantidade, 'Quantidade', { min: 1 }); next = tipo === 'entrada' ? p.quantidade + quantity : p.quantidade - quantity; if (next < 0) throw new HttpError(400, `Estoque insuficiente: só há ${p.quantidade} unidade(s).`); }
            this.run(`UPDATE produtos SET quantidade=?,atualizado_em=datetime('now') WHERE id=?`, next,id);
            this.run('INSERT INTO movimentacoes (produto_id,tipo,quantidade,saldo_apos,observacao,forma_pagamento,parcelas) VALUES (?,?,?,?,?,?,?)',id,tipo,quantity,next,obs,formaPagamento,parcelas);
          });
          result = { ...getProduct(id), id };
        } else throw new HttpError(404, 'Rota não encontrada.');
      }
      return json(result, status, cookieHeaders);
    } catch (error) {
      if (error instanceof HttpError) return json({ erro: error.message }, error.status);
      if (error?.cause?.message?.includes('UNIQUE constraint failed: usuarios.usuario') || String(error.message).includes('UNIQUE constraint failed: usuarios.usuario')) return json({ erro: 'Este usuário já existe.' }, 409);
      console.error(error);
      return json({ erro: 'Erro interno do servidor.' }, 500);
    }
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
    const id = env.ESTOQUE_DB.idFromName('loja');
    return env.ESTOQUE_DB.get(id).fetch(request);
  },
};
