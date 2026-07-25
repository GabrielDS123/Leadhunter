/**
 * ============================================================
 *  LEADHUNTER AI — VERSÃO STANDALONE (1 ÚNICO ARQUIVO)
 * ============================================================
 *
 * Objetivo: rodar a autenticação completa (cadastro, login,
 * recuperação de senha, perfil) sem precisar instalar nada
 * (zero dependências externas — só o Node.js) e sem precisar
 * de MySQL: os dados ficam em memória, então reiniciar o
 * processo apaga tudo. É pensado só para TESTAR RÁPIDO o fluxo
 * de ponta a ponta antes de partir para a versão "de verdade"
 * (backend em Express+Prisma+MySQL / frontend em React, já
 * entregues em arquivos separados).
 *
 * COMO RODAR:
 *   node leadhunter-standalone.js
 *   Depois abra http://localhost:3000 no navegador.
 *
 * O que este arquivo faz:
 *   1) Sobe um servidor HTTP puro (módulo "http" do Node).
 *   2) Expõe uma API REST em /api/auth/*.
 *   3) Serve, na mesma porta, uma página única (SPA) com HTML,
 *      CSS e JS embutidos, que consome essa API via fetch().
 *
 * Estrutura interna deste arquivo (procure pelos comentários):
 *   [1] Configuração e "banco de dados" em memória
 *   [2] Utilitários: hash de senha, JWT simples, resposta JSON
 *   [3] Handlers da API (register, login, forgot/reset, me)
 *   [4] Frontend (HTML/CSS/JS) como uma string única
 *   [5] Servidor HTTP e roteamento
 * ============================================================
 */

'use strict';

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

// ============================================================
// [1] CONFIGURAÇÃO E "BANCO DE DADOS" EM MEMÓRIA
// ============================================================

const PORT = process.env.PORT || 3000;
const JWT_SECRET = 'troque-este-segredo-em-producao'; // ok para testes locais
const ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutos
const RESET_TOKEN_TTL_MS = 30 * 60 * 1000; // 30 minutos

// "Tabelas" em memória — tudo é perdido ao reiniciar o processo.
const db = {
  users: [], // { id, name, email, passwordHash, salt, plan, createdAt }
  resetTokens: new Map(), // token -> { userId, expiresAt }
};

function findUserByEmail(email) {
  return db.users.find((u) => u.email.toLowerCase() === String(email).toLowerCase());
}

function findUserById(id) {
  return db.users.find((u) => u.id === id);
}

function sanitizeUser(user) {
  const { passwordHash, salt, ...safe } = user;
  return safe;
}

// ============================================================
// [2] UTILITÁRIOS: HASH DE SENHA, "JWT" SIMPLES, RESPOSTAS
// ============================================================

// Hash de senha com scrypt (nativo do Node, sem dependências externas).
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

function verifyPassword(password, salt, expectedHash) {
  const { hash } = hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(expectedHash));
}

// Implementação mínima de um token assinado (estilo JWT), usando
// apenas HMAC-SHA256 nativo — evita depender do pacote "jsonwebtoken".
function base64url(input) {
  return Buffer.from(input).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function signToken(payload) {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64url(JSON.stringify(payload));
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  return `${header}.${body}.${signature}`;
}

function verifyToken(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('Token malformado.');
  const [header, body, signature] = parts;
  const expectedSignature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  if (signature !== expectedSignature) throw new Error('Assinatura inválida.');

  const payload = JSON.parse(Buffer.from(body, 'base64').toString('utf8'));
  if (payload.exp && Date.now() > payload.exp) throw new Error('Token expirado.');
  return payload;
}

function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1e6) req.destroy(); // limite simples contra payload abusivo
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('JSON inválido.'));
      }
    });
    req.on('error', reject);
  });
}

function getBearerToken(req) {
  const header = req.headers['authorization'] || '';
  return header.startsWith('Bearer ') ? header.slice(7) : null;
}

// Validações simples, sem biblioteca externa.
function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPassword(password) {
  return typeof password === 'string' && password.length >= 8 && /[A-Z]/.test(password) && /[0-9]/.test(password);
}

// ============================================================
// [3] HANDLERS DA API
// ============================================================

async function handleRegister(req, res) {
  const { name, email, password } = await readJsonBody(req);

  if (!name || String(name).trim().length < 2) {
    return sendJson(res, 422, { success: false, message: 'Nome inválido.' });
  }
  if (!isValidEmail(email)) {
    return sendJson(res, 422, { success: false, message: 'E-mail inválido.' });
  }
  if (!isValidPassword(password)) {
    return sendJson(res, 422, {
      success: false,
      message: 'A senha deve ter no mínimo 8 caracteres, 1 maiúscula e 1 número.',
    });
  }
  if (findUserByEmail(email)) {
    return sendJson(res, 409, { success: false, message: 'Este e-mail já está cadastrado.' });
  }

  const { salt, hash } = hashPassword(password);
  const user = {
    id: crypto.randomUUID(),
    name: String(name).trim(),
    email: String(email).toLowerCase(),
    passwordHash: hash,
    salt,
    plan: 'FREE',
    createdAt: new Date().toISOString(),
  };
  db.users.push(user);

  const accessToken = signToken({ sub: user.id, exp: Date.now() + ACCESS_TOKEN_TTL_MS });

  sendJson(res, 201, {
    success: true,
    message: 'Cadastro realizado com sucesso.',
    user: sanitizeUser(user),
    accessToken,
  });
}

async function handleLogin(req, res) {
  const { email, password } = await readJsonBody(req);
  const user = findUserByEmail(email || '');

  if (!user || !verifyPassword(password || '', user.salt, user.passwordHash)) {
    return sendJson(res, 401, { success: false, message: 'E-mail ou senha inválidos.' });
  }

  const accessToken = signToken({ sub: user.id, exp: Date.now() + ACCESS_TOKEN_TTL_MS });

  sendJson(res, 200, {
    success: true,
    message: 'Login realizado com sucesso.',
    user: sanitizeUser(user),
    accessToken,
  });
}

async function handleForgotPassword(req, res) {
  const { email } = await readJsonBody(req);
  const user = findUserByEmail(email || '');

  // Responde sempre a mesma mensagem, exista ou não o e-mail,
  // para não revelar quais e-mails estão cadastrados.
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    db.resetTokens.set(token, { userId: user.id, expiresAt: Date.now() + RESET_TOKEN_TTL_MS });

    // Sem servidor de e-mail aqui: o "link" só aparece no console,
    // pra você poder testar o fluxo completo localmente.
    console.log(`\n[LeadHunter AI] Link de redefinição para ${user.email}:`);
    console.log(`  http://localhost:${PORT}/#/redefinir-senha?token=${token}\n`);
  }

  sendJson(res, 200, {
    success: true,
    message: 'Se o e-mail existir em nossa base, enviaremos as instruções (veja o console do servidor).',
  });
}

async function handleResetPassword(req, res) {
  const { token, password } = await readJsonBody(req);
  const entry = db.resetTokens.get(token);

  if (!entry || entry.expiresAt < Date.now()) {
    return sendJson(res, 400, { success: false, message: 'Token inválido ou expirado.' });
  }
  if (!isValidPassword(password)) {
    return sendJson(res, 422, {
      success: false,
      message: 'A senha deve ter no mínimo 8 caracteres, 1 maiúscula e 1 número.',
    });
  }

  const user = findUserById(entry.userId);
  const { salt, hash } = hashPassword(password);
  user.salt = salt;
  user.passwordHash = hash;

  db.resetTokens.delete(token);

  sendJson(res, 200, { success: true, message: 'Senha redefinida com sucesso.' });
}

function requireAuth(req, res) {
  const token = getBearerToken(req);
  if (!token) {
    sendJson(res, 401, { success: false, message: 'Token não informado.' });
    return null;
  }
  try {
    const payload = verifyToken(token);
    const user = findUserById(payload.sub);
    if (!user) throw new Error('Usuário não encontrado.');
    return user;
  } catch {
    sendJson(res, 401, { success: false, message: 'Token inválido ou expirado.' });
    return null;
  }
}

async function handleGetMe(req, res) {
  const user = requireAuth(req, res);
  if (!user) return;
  sendJson(res, 200, { success: true, user: sanitizeUser(user) });
}

async function handleUpdateMe(req, res) {
  const user = requireAuth(req, res);
  if (!user) return;

  const { name, email } = await readJsonBody(req);

  if (email && findUserByEmail(email) && findUserByEmail(email).id !== user.id) {
    return sendJson(res, 409, { success: false, message: 'Este e-mail já está em uso por outra conta.' });
  }

  if (name) user.name = String(name).trim();
  if (email) user.email = String(email).toLowerCase();

  sendJson(res, 200, { success: true, user: sanitizeUser(user) });
}

// ============================================================
// [4] FRONTEND (HTML + CSS + JS) — TUDO EMBUTIDO NESTE ARQUIVO
// ============================================================

const FRONTEND_HTML = `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>LeadHunter AI — Acesso</title>
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
<style>
  :root {
    --bg: #0D1A17;
    --panel: #142623;
    --card: #1B322D;
    --border: rgba(79, 209, 181, 0.16);
    --signal: #4FD1B5;
    --signal-bright: #8CF0D9;
    --signal-dim: #2E7A68;
    --score: #F0A94E;
    --ink: #EAF3EF;
    --ink-muted: #8FA79E;
    --ink-faint: #5C716B;
    --danger: #E8654F;
  }
  * { box-sizing: border-box; }
  html, body, #root { height: 100%; margin: 0; }
  body {
    background: var(--bg);
    color: var(--ink);
    font-family: 'Inter', sans-serif;
    background-image:
      radial-gradient(circle at 15% 10%, rgba(79,209,181,0.06), transparent 40%),
      radial-gradient(circle at 85% 90%, rgba(240,169,78,0.05), transparent 40%);
  }
  h1, h2, .display { font-family: 'Space Grotesk', sans-serif; }
  .mono { font-family: 'JetBrains Mono', monospace; }
  a { color: var(--signal); text-decoration: none; }
  a:hover { text-decoration: underline; }
  :focus-visible { outline: 2px solid var(--signal); outline-offset: 2px; border-radius: 4px; }

  .layout { display: flex; min-height: 100vh; width: 100%; }
  .radar-panel {
    position: relative; width: 42%; border-right: 1px solid var(--border);
    background: var(--panel); padding: 40px; display: flex; flex-direction: column;
    justify-content: space-between;
  }
  @media (max-width: 1023px) { .radar-panel { display: none; } }
  .form-panel { flex: 1; display: flex; align-items: center; justify-content: center; padding: 48px 24px; }
  .form-box { width: 100%; max-width: 360px; }
  .mobile-logo { display: none; margin-bottom: 32px; font-size: 20px; font-weight: 600; }
  @media (max-width: 1023px) { .mobile-logo { display: block; } }

  .badge-live { display: flex; align-items: center; gap: 8px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--signal); animation: blip 2.4s ease-in-out infinite; }
  .radar-title { margin: 16px 0 0; font-size: 28px; font-weight: 600; line-height: 1.2; }
  .radar-sub { margin-top: 12px; max-width: 280px; font-size: 14px; color: var(--ink-muted); }

  .radar-wrap { position: relative; width: 100%; max-width: 280px; aspect-ratio: 1 / 1; margin: 24px auto; }
  .ring { position: absolute; border: 1px solid var(--border); border-radius: 50%; }
  .ring.r1 { inset: 0; } .ring.r2 { inset: 15%; } .ring.r3 { inset: 32%; } .ring.r4 { inset: 48%; }
  .sweep { position: absolute; inset: 0; animation: sweep 4.5s linear infinite; }
  .sweep::before {
    content: ''; position: absolute; left: 50%; top: 50%; height: 50%; width: 2px; transform-origin: top;
    background: linear-gradient(to bottom, rgba(79,209,181,0.85), transparent);
  }
  .blip { position: absolute; width: 10px; height: 10px; margin: -5px; border-radius: 50%; background: var(--score);
    box-shadow: 0 0 10px 2px rgba(240,169,78,0.55); animation: blip 2.4s ease-in-out infinite; }

  .log-box { border: 1px solid var(--border); background: rgba(20,38,35,0.6); border-radius: 8px; padding: 12px; }
  .log-label { margin: 0 0 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.15em; color: var(--ink-faint); }
  .log-line { font-size: 12px; color: var(--signal-bright); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; animation: rise 0.35s ease-out both; }

  h2.title { font-size: 24px; font-weight: 600; margin: 0; }
  p.subtitle { margin: 8px 0 0; font-size: 14px; color: var(--ink-muted); }

  form { margin-top: 32px; display: flex; flex-direction: column; gap: 16px; }
  label { display: block; }
  label span { display: block; margin-bottom: 6px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--ink-muted); font-family: 'JetBrains Mono', monospace; }
  input {
    width: 100%; border-radius: 6px; border: 1px solid var(--border); background: var(--card);
    color: var(--ink); padding: 10px 14px; font-size: 14px; transition: border-color .15s;
  }
  input::placeholder { color: var(--ink-faint); }
  input:focus { border-color: var(--signal); outline: none; }
  input.error { border-color: var(--danger); }
  .field-error { display: block; margin-top: 4px; font-size: 12px; color: var(--danger); }

  .row-end { display: flex; justify-content: flex-end; }
  .link-muted { font-size: 12px; color: var(--ink-muted); }

  button.primary {
    width: 100%; display: flex; align-items: center; justify-content: center; gap: 8px;
    border: none; border-radius: 6px; background: var(--signal); color: var(--bg);
    font-weight: 600; font-size: 14px; padding: 10px 16px; cursor: pointer; transition: opacity .15s;
  }
  button.primary:hover { opacity: .9; }
  button.primary:disabled { opacity: .5; cursor: not-allowed; }
  .spinner { width: 14px; height: 14px; border-radius: 50%; border: 2px solid rgba(13,26,23,.4); border-top-color: var(--bg); animation: spin .6s linear infinite; }

  .bottom-note { margin-top: 24px; text-align: center; font-size: 14px; color: var(--ink-muted); }

  .banner { margin-bottom: 20px; border-radius: 6px; padding: 10px 14px; font-size: 14px; border: 1px solid; animation: rise .35s ease-out both; }
  .banner.error { border-color: rgba(232,101,79,.4); background: rgba(232,101,79,.1); color: var(--danger); }
  .banner.success { border-color: rgba(46,122,104,.5); background: rgba(46,122,104,.1); color: var(--signal-bright); }

  .profile-wrap { min-height: 100vh; padding: 40px 24px; }
  .profile-inner { max-width: 560px; margin: 0 auto; }
  .profile-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 32px; }
  .logout-btn { background: none; border: none; color: var(--ink-muted); font-family: 'JetBrains Mono', monospace;
    font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; cursor: pointer; }
  .logout-btn:hover { color: var(--danger); }
  .card { border: 1px solid var(--border); background: var(--panel); border-radius: 8px; padding: 24px; }
  .card-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 24px; }
  .plan-badge { border-radius: 999px; padding: 4px 12px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; font-family: 'JetBrains Mono', monospace; }
  .plan-badge.free { background: rgba(79,209,181,0.15); color: var(--signal); }
  .plan-badge.premium { background: rgba(240,169,78,0.15); color: var(--score); }
  .btn-inline { width: auto; padding: 10px 24px; }
  .footnote { margin-top: 24px; text-align: center; font-family: 'JetBrains Mono', monospace; font-size: 12px; color: var(--ink-faint); }

  @keyframes sweep { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
  @keyframes blip { 0%, 100% { opacity: .15; transform: scale(.85); } 50% { opacity: 1; transform: scale(1.15); } }
  @keyframes rise { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration: .001ms !important; animation-iteration-count: 1 !important; }
  }
</style>
</head>
<body>
<div id="root"></div>
<script>
(function () {
  'use strict';

  // ---------- Estado e helpers de sessão ----------
  var TOKEN_KEY = 'lh_access_token';
  function getToken() { return localStorage.getItem(TOKEN_KEY); }
  function setToken(t) { localStorage.setItem(TOKEN_KEY, t); }
  function clearToken() { localStorage.removeItem(TOKEN_KEY); }

  async function api(path, options) {
    options = options || {};
    var headers = { 'Content-Type': 'application/json' };
    var token = getToken();
    if (token) headers['Authorization'] = 'Bearer ' + token;
    var res = await fetch('/api' + path, {
      method: options.method || 'GET',
      headers: headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      var err = new Error(data.message || 'Erro na requisição.');
      err.data = data;
      throw err;
    }
    return data;
  }

  // ---------- Radar (elemento assinatura) ----------
  var BLIPS = [
    { top: '28%', left: '62%', delay: '0s' },
    { top: '55%', left: '74%', delay: '0.6s' },
    { top: '68%', left: '38%', delay: '1.2s' },
    { top: '40%', left: '22%', delay: '1.8s' },
    { top: '20%', left: '40%', delay: '2.4s' },
  ];
  var LOG_LINES = [
    '23.55S, 46.63W · Padaria Bom Trigo · SEM SITE · score 88',
    '19.92S, 43.94W · Clínica Vitalis · SITE ANTIGO · score 71',
    '30.03S, 51.22W · Ótica Horizonte · SEM SSL · score 65',
    '8.05S, 34.90W · Studio Fit Norte · SEM WHATSAPP · score 79',
    '12.97S, 38.50W · Auto Peças Bahia · SEM DOMÍNIO · score 82',
  ];

  function radarPanelHtml() {
    var blipsHtml = BLIPS.map(function (b) {
      return '<div class="blip" style="top:' + b.top + ';left:' + b.left + ';animation-delay:' + b.delay + '"></div>';
    }).join('');
    return (
      '<div class="radar-panel">' +
        '<div>' +
          '<div class="badge-live"><span class="dot"></span><span class="mono" style="font-size:12px;text-transform:uppercase;letter-spacing:.2em;color:var(--signal)">varredura ativa</span></div>' +
          '<h1 class="radar-title">LeadHunter <span style="color:var(--signal)">AI</span></h1>' +
          '<p class="radar-sub">O radar cruza dados públicos para encontrar empresas com presença digital fraca — antes que a concorrência chegue nelas.</p>' +
        '</div>' +
        '<div class="radar-wrap">' +
          '<div class="ring r1"></div><div class="ring r2"></div><div class="ring r3"></div><div class="ring r4"></div>' +
          '<div class="sweep"></div>' +
          blipsHtml +
        '</div>' +
        '<div class="log-box"><p class="log-label mono">último sinal detectado</p><p class="log-line mono" id="log-line">' + LOG_LINES[0] + '</p></div>' +
      '</div>'
    );
  }

  function startLogTicker() {
    var i = 0;
    setInterval(function () {
      i = (i + 1) % LOG_LINES.length;
      var el = document.getElementById('log-line');
      if (!el) return;
      el.style.animation = 'none';
      void el.offsetWidth;
      el.style.animation = '';
      el.textContent = LOG_LINES[i];
    }, 2600);
  }

  // ---------- Layout genérico de autenticação ----------
  function renderAuthLayout(title, subtitle, formHtml) {
    document.getElementById('root').innerHTML =
      '<div class="layout">' +
        radarPanelHtml() +
        '<div class="form-panel">' +
          '<div class="form-box">' +
            '<div class="mobile-logo display">LeadHunter <span style="color:var(--signal)">AI</span></div>' +
            '<h2 class="title display">' + title + '</h2>' +
            (subtitle ? '<p class="subtitle">' + subtitle + '</p>' : '') +
            '<div id="banner-area"></div>' +
            formHtml +
          '</div>' +
        '</div>' +
      '</div>';
    startLogTicker();
  }

  function showBanner(type, message) {
    var area = document.getElementById('banner-area');
    if (!area) return;
    area.innerHTML = message ? '<div class="banner ' + type + '">' + message + '</div>' : '';
  }

  function setFieldError(name, message) {
    var input = document.querySelector('[name="' + name + '"]');
    if (!input) return;
    input.classList.add('error');
    var existing = input.parentElement.querySelector('.field-error');
    if (existing) existing.remove();
    if (message) {
      var span = document.createElement('span');
      span.className = 'field-error';
      span.textContent = message;
      input.parentElement.appendChild(span);
    }
  }

  function clearFieldErrors(names) {
    names.forEach(function (n) {
      var input = document.querySelector('[name="' + n + '"]');
      if (!input) return;
      input.classList.remove('error');
      var existing = input.parentElement.querySelector('.field-error');
      if (existing) existing.remove();
    });
  }

  function setLoading(button, loading, label) {
    button.disabled = loading;
    button.innerHTML = loading ? '<span class="spinner"></span>' + label : label;
  }

  // ---------- Telas ----------
  function renderLogin() {
    renderAuthLayout(
      'Entrar na conta',
      'Acesse o painel de prospecção do LeadHunter AI.',
      '<form id="login-form">' +
        '<label><span>E-mail</span><input type="email" name="email" required placeholder="voce@empresa.com" /></label>' +
        '<label><span>Senha</span><input type="password" name="password" required placeholder="••••••••" /></label>' +
        '<div class="row-end"><a class="link-muted" href="#/esqueci-senha">Esqueceu a senha?</a></div>' +
        '<button class="primary" type="submit">Entrar</button>' +
      '</form>' +
      '<p class="bottom-note">Ainda não tem conta? <a href="#/cadastro">Criar conta</a></p>'
    );

    document.getElementById('login-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showBanner('error', '');
      var btn = e.target.querySelector('button');
      setLoading(btn, true, 'Entrar');
      var form = new FormData(e.target);
      try {
        var data = await api('/auth/login', { method: 'POST', body: { email: form.get('email'), password: form.get('password') } });
        setToken(data.accessToken);
        location.hash = '#/perfil';
      } catch (err) {
        showBanner('error', err.message);
      } finally {
        setLoading(btn, false, 'Entrar');
      }
    });
  }

  function renderRegister() {
    renderAuthLayout(
      'Criar conta',
      'Comece a encontrar empresas sem site na sua região. Plano gratuito.',
      '<form id="register-form">' +
        '<label><span>Nome</span><input name="name" required placeholder="Seu nome" /></label>' +
        '<label><span>E-mail</span><input type="email" name="email" required placeholder="voce@empresa.com" /></label>' +
        '<label><span>Senha</span><input type="password" name="password" required placeholder="mín. 8 caracteres, 1 maiúscula e 1 número" /></label>' +
        '<button class="primary" type="submit">Criar conta</button>' +
      '</form>' +
      '<p class="bottom-note">Já tem conta? <a href="#/login">Entrar</a></p>'
    );

    document.getElementById('register-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showBanner('error', '');
      clearFieldErrors(['name', 'email', 'password']);
      var btn = e.target.querySelector('button');
      setLoading(btn, true, 'Criar conta');
      var form = new FormData(e.target);
      try {
        var data = await api('/auth/register', {
          method: 'POST',
          body: { name: form.get('name'), email: form.get('email'), password: form.get('password') },
        });
        setToken(data.accessToken);
        location.hash = '#/perfil';
      } catch (err) {
        showBanner('error', err.message);
      } finally {
        setLoading(btn, false, 'Criar conta');
      }
    });
  }

  function renderForgotPassword() {
    renderAuthLayout(
      'Recuperar senha',
      'Informe seu e-mail e enviaremos as instruções de redefinição.',
      '<form id="forgot-form">' +
        '<label><span>E-mail</span><input type="email" name="email" required placeholder="voce@empresa.com" /></label>' +
        '<button class="primary" type="submit">Enviar instruções</button>' +
      '</form>' +
      '<p class="bottom-note"><a href="#/login">Voltar ao login</a></p>'
    );

    document.getElementById('forgot-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showBanner('error', '');
      var btn = e.target.querySelector('button');
      setLoading(btn, true, 'Enviar instruções');
      var form = new FormData(e.target);
      try {
        await api('/auth/forgot-password', { method: 'POST', body: { email: form.get('email') } });
        showBanner('success', 'Se o e-mail existir em nossa base, o link aparece no console do servidor.');
        e.target.style.display = 'none';
      } catch (err) {
        showBanner('error', err.message);
      } finally {
        setLoading(btn, false, 'Enviar instruções');
      }
    });
  }

  function renderResetPassword(token) {
    renderAuthLayout(
      'Redefinir senha',
      'Escolha uma nova senha para sua conta.',
      '<form id="reset-form">' +
        '<label><span>Nova senha</span><input type="password" name="password" required placeholder="mín. 8 caracteres, 1 maiúscula e 1 número" /></label>' +
        '<button class="primary" type="submit">Salvar nova senha</button>' +
      '</form>' +
      '<p class="bottom-note"><a href="#/login">Voltar ao login</a></p>'
    );

    document.getElementById('reset-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showBanner('error', '');
      if (!token) { showBanner('error', 'Link inválido. Solicite uma nova redefinição de senha.'); return; }
      var btn = e.target.querySelector('button');
      setLoading(btn, true, 'Salvar nova senha');
      var form = new FormData(e.target);
      try {
        await api('/auth/reset-password', { method: 'POST', body: { token: token, password: form.get('password') } });
        location.hash = '#/login';
      } catch (err) {
        showBanner('error', err.message);
      } finally {
        setLoading(btn, false, 'Salvar nova senha');
      }
    });
  }

  async function renderProfile() {
    var token = getToken();
    if (!token) { location.hash = '#/login'; return; }

    var user;
    try {
      var data = await api('/auth/me');
      user = data.user;
    } catch (err) {
      clearToken();
      location.hash = '#/login';
      return;
    }

    var planLabel = user.plan === 'PREMIUM' ? 'Premium' : 'Gratuito';
    var planClass = user.plan === 'PREMIUM' ? 'premium' : 'free';

    document.getElementById('root').innerHTML =
      '<div class="profile-wrap"><div class="profile-inner">' +
        '<div class="profile-top">' +
          '<span class="display" style="font-size:20px;font-weight:600">LeadHunter <span style="color:var(--signal)">AI</span></span>' +
          '<button class="logout-btn mono" id="logout-btn">sair</button>' +
        '</div>' +
        '<div class="card">' +
          '<div class="card-head">' +
            '<h1 class="display" style="font-size:24px;font-weight:600;margin:0">Seu perfil</h1>' +
            '<span class="plan-badge ' + planClass + ' mono">plano ' + planLabel + '</span>' +
          '</div>' +
          '<div id="banner-area"></div>' +
          '<form id="profile-form">' +
            '<label><span>Nome</span><input name="name" required value="' + (user.name || '') + '" /></label>' +
            '<label><span>E-mail</span><input type="email" name="email" required value="' + (user.email || '') + '" /></label>' +
            '<button class="primary btn-inline" type="submit">Salvar alterações</button>' +
          '</form>' +
        '</div>' +
        '<p class="footnote">o painel completo de prospecção chega nas próximas etapas do projeto</p>' +
      '</div></div>';

    document.getElementById('logout-btn').addEventListener('click', function () {
      clearToken();
      location.hash = '#/login';
    });

    document.getElementById('profile-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      showBanner('error', '');
      var btn = e.target.querySelector('button');
      setLoading(btn, true, 'Salvar alterações');
      var form = new FormData(e.target);
      try {
        await api('/auth/me', { method: 'PUT', body: { name: form.get('name'), email: form.get('email') } });
        showBanner('success', 'Perfil atualizado com sucesso.');
      } catch (err) {
        showBanner('error', err.message);
      } finally {
        setLoading(btn, false, 'Salvar alterações');
      }
    });
  }

  // ---------- Roteador simples baseado em hash ----------
  function router() {
    var hash = location.hash || '#/login';
    var [path, query] = hash.replace('#', '').split('?');
    var params = new URLSearchParams(query || '');

    if (path === '/login') return renderLogin();
    if (path === '/cadastro') return renderRegister();
    if (path === '/esqueci-senha') return renderForgotPassword();
    if (path === '/redefinir-senha') return renderResetPassword(params.get('token'));
    if (path === '/perfil') return renderProfile();
    location.hash = '#/login';
  }

  window.addEventListener('hashchange', router);
  window.addEventListener('DOMContentLoaded', router);
})();
</script>
</body>
</html>`;

// ============================================================
// [5] SERVIDOR HTTP E ROTEAMENTO
// ============================================================

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://localhost:${PORT}`);
    const { pathname } = url;
    const { method } = req;

    // ---- Rotas da API ----
    if (pathname === '/api/auth/register' && method === 'POST') return await handleRegister(req, res);
    if (pathname === '/api/auth/login' && method === 'POST') return await handleLogin(req, res);
    if (pathname === '/api/auth/forgot-password' && method === 'POST') return await handleForgotPassword(req, res);
    if (pathname === '/api/auth/reset-password' && method === 'POST') return await handleResetPassword(req, res);
    if (pathname === '/api/auth/me' && method === 'GET') return await handleGetMe(req, res);
    if (pathname === '/api/auth/me' && method === 'PUT') return await handleUpdateMe(req, res);

    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { success: false, message: 'Rota não encontrada.' });
    }

    // ---- Qualquer outra rota devolve a SPA (o roteamento real é feito no browser via #hash) ----
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(FRONTEND_HTML);
  } catch (err) {
    console.error(err);
    sendJson(res, 500, { success: false, message: 'Erro interno no servidor.' });
  }
});

server.listen(PORT, () => {
  console.log(`\nLeadHunter AI (standalone) rodando em http://localhost:${PORT}`);
  console.log('Dados em memória — reiniciar o processo apaga tudo. Só para testes.\n');
});
