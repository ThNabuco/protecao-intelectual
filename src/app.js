import fs from "node:fs";
import path from "node:path";
import express from "express";
import cookieParser from "cookie-parser";
import multer from "multer";
import { loadConfig } from "./config.js";
import { openDb, audit } from "./db.js";
import { ensureDemoPki, verifyStamp } from "./pki.js";
import { createIntegrations, setProviderAvailable, hashBuffer } from "./integrations.js";
import { hashPassword, verifyPassword, randomToken } from "./crypto.js";
import { generateTotpSecret, totpCode, verifyTotp } from "./totp.js";
import { inspectUpload } from "./upload.js";
import { verifyAdvSignSignature } from "./webhook.js";
import { appendEvent, recordView, listEvents, listViews, verifyChain } from "./timeline.js";
import { id, nowIso, publicCode, sha256Hex } from "./ids.js";
import { layout, esc } from "./html.js";
import { seedDemo, listDemoSecrets } from "./seed.js";
import { maskEmail, maskName, maskPhone } from "./mask.js";
import { requestPasswordReset, findValidReset, completePasswordReset, sanitizeOutbox } from "./recovery.js";
import {
  DISCLAIMER,
  termsText,
  fileKeepNote,
  signatureNote,
  timestampNote,
  uploadNote,
  PLANS_NOTE,
  RECOVERY_NOTE,
  CATEGORIES,
} from "./copy.js";
import {
  SIGNATURE_PROVIDERS,
  providerInfo,
  listIntegrations,
  enabledIntegrations,
  providerLabel,
  saveIntegration,
} from "./signatures.js";

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 16 * 1024 * 1024 } });

export function createApp(overrides = {}) {
  const config = loadConfig(overrides);
  const db = openDb(config);
  const pki = ensureDemoPki(config.pkiDir);
  const integrations = createIntegrations({ db, config, pki });
  if (config.seedDemoAccounts) seedDemo(db);
  sanitizeOutbox(config);

  const app = express();
  app.disable("x-powered-by");
  app.use(cookieParser(config.sessionSecret));
  app.use("/webhooks/advsign", express.raw({ type: "*/*", limit: "1mb" }));
  app.use(express.urlencoded({ extended: false, limit: "1mb" }));
  app.use(express.json({ limit: "1mb" }));
  app.use(express.static(path.join(config.root, "public")));

  app.use((req, res, next) => {
    req.user = loadUser(db, req, config);
    next();
  });

  const page = (req, res, title, body, status = 200) => {
    res.status(status).type("html").send(
      layout({
        title,
        user: req.user && !req.user.pending2fa ? req.user : null,
        demo: config.isDemo,
        uso: config.isUso || config.isProduction,
        flash: req.query.aviso || "",
        body,
      }),
    );
  };

  app.get("/", (req, res) => {
    const demoBlock = config.showDemoShortcuts ? demoAccountsHtml(db) : "";
    const intro = config.isDemo
      ? "Registro de arquivos, linha do tempo da obra, contratos e notificações, nesta demonstração."
      : "Crie a sua conta, registre arquivos, acompanhe a linha do tempo, os contratos e as notificações.";
    page(
      req,
      res,
      "Início",
      `<section class="card hero-card">
        <p class="eyebrow">PI Digital</p>
        <h1>Proteção Intelectual</h1>
        <p>${intro}</p>
        <p class="note">${esc(DISCLAIMER)}</p>
        <p class="actions"><a class="button" href="/cadastro">Criar conta</a> <a class="button secondary" href="/entrar">Entrar</a></p>
      </section>
      <section class="card">
        <h2>Como funciona</h2>
        <ol class="steps">
          <li><strong>Registre a obra</strong><span class="muted">O SHA-256 é gerado e recebe o Carimbo ICP-Brasil. Você escolhe guardar o arquivo original no cofre ou registrar só o hash.</span></li>
          <li><strong>Acompanhe a obra</strong><span class="muted">Linha do tempo, cofre com os itens e o registro de quem acessou a obra.</span></li>
          <li><strong>Contratos e assinatura</strong><span class="muted">Escolha a plataforma de assinatura habilitada para cada contrato.</span></li>
          <li><strong>Notificações</strong><span class="muted">A notificação só sai depois de aprovada.</span></li>
        </ol>
      </section>${demoBlock}`,
    );
  });

  app.get("/cadastro", (req, res) => {
    page(
      req,
      res,
      "Criar conta",
      `<section class="card">
        <h1>Criar conta</h1>
        <p class="note">${config.isDemo ? "Use dados fictícios nesta demonstração." : "Use um e-mail que você consiga acessar depois, quando o envio estiver ligado."}</p>
        <form method="post" action="/cadastro">
          <label>Nome</label><input name="name" required>
          <label>E-mail</label><input name="email" type="email" required>
          <label>Senha</label><input name="password" type="password" minlength="10" required>
          <label><input type="checkbox" name="terms" value="1" required> Li e aceito os termos</label>
          <p class="note">${esc(termsText(config))}</p>
          <label><input type="checkbox" name="disclaimer" value="1" required> Li o aviso sobre o nome Proteção Intelectual</label>
          <p class="note">${esc(DISCLAIMER)}</p>
          <button type="submit">Criar conta</button>
        </form>
      </section>`,
    );
  });

  app.post("/cadastro", (req, res) => {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!name || !email || password.length < 10 || req.body.terms !== "1" || req.body.disclaimer !== "1") {
      return page(req, res, "Criar conta", `<p class="bad">Preencha os dados, aceite os termos e o aviso do nome.</p>`, 400);
    }
    if (db.prepare("SELECT id FROM users WHERE email = ?").get(email)) {
      return page(req, res, "Criar conta", `<p class="bad">Este e-mail já está em uso.</p>`, 400);
    }
    const tenantId = id("ten_");
    const userId = id("usr_");
    const now = nowIso();
    db.prepare("INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)").run(tenantId, name, now);
    db.prepare(
      `INSERT INTO users (id, tenant_id, email, name, password_hash, role, totp_secret, totp_enabled, can_approve, terms_accepted_at, disclaimer_accepted_at, created_at)
       VALUES (?, ?, ?, ?, ?, 'owner', NULL, 0, 1, ?, ?, ?)`,
    ).run(userId, tenantId, email, name, hashPassword(password), now, now, now);
    audit(db, { tenantId, actorUserId: userId, action: "cadastro" });
    startSession(db, res, config, userId, true);
    res.redirect("/segundo-fator");
  });

  app.get("/entrar", (req, res) => {
    page(
      req,
      res,
      "Entrar",
      `<section class="card">
        <h1>Entrar</h1>
        <form method="post" action="/entrar">
          <label>E-mail</label><input name="email" type="email" required>
          <label>Senha</label><input name="password" type="password" required>
          <button type="submit">Entrar</button>
        </form>
        <p><a href="/recuperar">Esqueci a senha</a></p>
      </section>${config.showDemoShortcuts ? demoAccountsHtml(db) : ""}`,
    );
  });

  app.post("/entrar", (req, res) => {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const ip = req.ip || "local";
    if (tooManyLogins(db, email, ip, config)) {
      return page(req, res, "Entrar", `<p class="bad">Muitas tentativas. Espere alguns minutos.</p>`, 429);
    }
    const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
    const ok = user && verifyPassword(password, user.password_hash);
    db.prepare("INSERT INTO login_attempts (email, ip, success, created_at) VALUES (?, ?, ?, ?)").run(
      email,
      ip,
      ok ? 1 : 0,
      nowIso(),
    );
    if (!ok) return page(req, res, "Entrar", `<p class="bad">E-mail ou senha não conferem.</p>`, 401);
    const needs2fa = user.role === "admin" || user.can_approve === 1;
    startSession(db, res, config, user.id, needs2fa);
    audit(db, { tenantId: user.tenant_id, actorUserId: user.id, action: "login" });
    res.redirect(needs2fa ? "/segundo-fator" : "/painel");
  });

  app.get("/segundo-fator", requireLogin(false), (req, res) => {
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    if (!user.totp_enabled) {
      const secret = user.totp_secret || generateTotpSecret();
      if (!user.totp_secret) db.prepare("UPDATE users SET totp_secret = ? WHERE id = ?").run(secret, user.id);
      const demoCode = config.showCurrentTotp ? `<p>Código atual da demonstração: <strong class="mono">${totpCode(secret)}</strong></p>` : "";
      return page(
        req,
        res,
        "Segundo fator",
        `<section class="card">
          <h1>Ativar o segundo fator</h1>
          <p>Quem administra ou aprova notificação precisa deste passo.</p>
          <p>Segredo para o aplicativo autenticador: <span class="mono">${esc(secret)}</span></p>
          ${demoCode}
          <form method="post" action="/segundo-fator/ativar">
            <label>Código de 6 dígitos</label><input name="code" inputmode="numeric" required>
            <button type="submit">Ativar e entrar</button>
          </form>
        </section>`,
      );
    }
    const demoCode = config.showCurrentTotp
      ? `<p>Código atual da demonstração: <strong class="mono">${totpCode(user.totp_secret)}</strong></p>`
      : "";
    page(
      req,
      res,
      "Segundo fator",
      `<section class="card">
        <h1>Segundo fator</h1>
        ${demoCode}
        <form method="post" action="/segundo-fator">
          <label>Código de 6 dígitos</label><input name="code" inputmode="numeric" required>
          <button type="submit">Confirmar</button>
        </form>
      </section>`,
    );
  });

  app.post("/segundo-fator/ativar", requireLogin(false), (req, res) => {
    const limited = rejectIfTotpLimited(db, req, res, page, config);
    if (limited) return limited;
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    const ok = Boolean(user.totp_secret && verifyTotp(user.totp_secret, req.body.code));
    recordTotpAttempt(db, user.id, req.ip || "local", ok);
    if (!ok) {
      return page(req, res, "Segundo fator", `<p class="bad">Código não confere.</p>`, 401);
    }
    db.prepare("UPDATE users SET totp_enabled = 1 WHERE id = ?").run(user.id);
    db.prepare("UPDATE sessions SET pending_2fa = 0 WHERE id = ?").run(req.user.sessionId);
    res.redirect("/painel");
  });

  app.post("/segundo-fator", requireLogin(false), (req, res) => {
    const limited = rejectIfTotpLimited(db, req, res, page, config);
    if (limited) return limited;
    const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
    const ok = Boolean(user.totp_enabled && verifyTotp(user.totp_secret, req.body.code));
    recordTotpAttempt(db, user.id, req.ip || "local", ok);
    if (!ok) {
      return page(req, res, "Segundo fator", `<p class="bad">Código não confere.</p>`, 401);
    }
    db.prepare("UPDATE sessions SET pending_2fa = 0 WHERE id = ?").run(req.user.sessionId);
    res.redirect("/painel");
  });

  app.get("/recuperar", (req, res) => {
    page(
      req,
      res,
      "Recuperar senha",
      `<section class="card">
        <h1>Recuperar senha</h1>
        <p class="note">${esc(RECOVERY_NOTE)}</p>
        <form method="post" action="/recuperar">
          <label>E-mail da conta</label><input name="email" type="email" required>
          <button type="submit">Registrar pedido</button>
        </form>
      </section>`,
    );
  });

  app.post("/recuperar", (req, res) => {
    const result = requestPasswordReset(db, config, { email: req.body.email, ip: req.ip || "local" });
    if (result.limited) {
      return page(req, res, "Recuperar senha", `<p class="bad">Muitos pedidos. Espere alguns minutos.</p>`, 429);
    }
    page(
      req,
      res,
      "Recuperar senha",
      `<section class="card">
        <h1>Pedido registrado</h1>
        <p>Se existir uma conta com este e-mail, o pedido de recuperação ficou registrado.</p>
        <p class="note">${esc(RECOVERY_NOTE)}</p>
        <p><a href="/entrar">Voltar para entrar</a></p>
      </section>`,
    );
  });

  app.get("/redefinir/:token", (req, res) => {
    const row = findValidReset(db, req.params.token);
    if (!row) return page(req, res, "Redefinir senha", `<p>Este caminho de redefinição não está válido.</p>`, 400);
    page(
      req,
      res,
      "Redefinir senha",
      `<section class="card">
        <h1>Redefinir senha</h1>
        <form method="post" action="/redefinir/${esc(req.params.token)}">
          <label>Nova senha</label><input name="password" type="password" minlength="10" required>
          <button type="submit">Guardar nova senha</button>
        </form>
      </section>`,
    );
  });

  app.post("/redefinir/:token", (req, res) => {
    const result = completePasswordReset(db, { token: req.params.token, password: req.body.password });
    if (!result.ok) {
      return page(req, res, "Redefinir senha", `<p class="bad">Não foi possível redefinir a senha. Peça um novo caminho.</p>`, 400);
    }
    res.redirect("/entrar?aviso=Senha redefinida. Entre de novo.");
  });

  app.get("/planos", (req, res) => {
    page(
      req,
      res,
      "Planos",
      `<section class="card">
        <h1>Planos e pagamento</h1>
        <p>${esc(PLANS_NOTE)}</p>
      </section>`,
    );
  });

  app.get("/integracoes", requireReady, (req, res) => {
    const list = listIntegrations(db, req.user.tenant_id);
    page(
      req,
      res,
      "Integrações de assinatura",
      `<section class="card hero-card">
        <p class="eyebrow">Integrações</p>
        <h1>Integrações de assinatura</h1>
        <p>Habilite as plataformas que esta conta pode usar nos contratos. A ligação é simulada: não pedimos credencial e nenhum fornecedor é chamado.</p>
        <p class="note">ADV Sign para fluxos sem certificado ICP-Brasil. PluroSign e SafeWeb para quando o certificado ICP-Brasil for necessário. DocuSign e outras plataformas também podem ser habilitadas.</p>
      </section>
      <div class="grid two">
        ${list.map((p) => integrationCard(p)).join("")}
      </div>`,
    );
  });

  app.post("/integracoes/:provider", requireReady, (req, res) => {
    const key = String(req.params.provider || "");
    const info = providerInfo(key);
    if (!info) return notFound(req, res, page);
    const current = listIntegrations(db, req.user.tenant_id).find((p) => p.key === key);
    const action = String(req.body.acao || "");
    let enabled = current.enabled;
    let connected = current.connected;
    let customName = info.custom ? current.customName || null : null;
    let aviso = "";
    if (action === "habilitar") {
      enabled = true;
      aviso = `${current.name} habilitada na simulação.`;
    } else if (action === "desabilitar") {
      enabled = false;
      aviso = `${current.name} desabilitada.`;
    } else if (action === "integrar") {
      enabled = true;
      connected = true;
      aviso = `${current.name} integrada na simulação. Nenhuma credencial foi usada.`;
    } else if (action === "nome" && info.custom) {
      const name = String(req.body.nome || "").trim().slice(0, 60);
      if (!name) return res.redirect(`/integracoes?aviso=${encodeURIComponent("Informe o nome da outra plataforma.")}`);
      customName = name;
      aviso = "Nome da outra plataforma guardado.";
    } else {
      return res.redirect("/integracoes");
    }
    saveIntegration(db, {
      tenantId: req.user.tenant_id,
      provider: key,
      enabled,
      connected,
      customName,
      userId: req.user.id,
    });
    audit(db, { tenantId: req.user.tenant_id, actorUserId: req.user.id, action: "integracao_assinatura", detail: { provider: key, acao: action } });
    res.redirect(`/integracoes?aviso=${encodeURIComponent(aviso)}`);
  });

  app.post("/sair", (req, res) => {
    if (req.user?.sessionId) db.prepare("DELETE FROM sessions WHERE id = ?").run(req.user.sessionId);
    res.clearCookie("pi_session");
    res.redirect("/");
  });

  app.get("/painel", requireReady, (req, res) => {
    const works = db.prepare("SELECT * FROM works WHERE tenant_id = ? ORDER BY created_at DESC").all(req.user.tenant_id);
    const rows = works
      .map((work) => `<tr><td data-label="Obra"><a class="row-link" href="/obras/${esc(work.id)}">${esc(work.title)}</a></td><td data-label="Categoria"><span class="pill">${esc(work.category)}</span></td><td data-label="Quando">${esc(formatWhen(work.created_at))}</td></tr>`)
      .join("");
    page(
      req,
      res,
      "Painel",
      `<section class="card">
        <h1>Olá, ${esc(req.user.name)}</h1>
        <p class="note">${esc(DISCLAIMER)}</p>
        <p><a class="button" href="/obras/nova">Registrar um arquivo</a></p>
      </section>
      <section class="card">
        <h2>Obras desta conta</h2>
        ${works.length ? `<div class="table-wrap"><table class="stack"><thead><tr><th>Obra</th><th>Categoria</th><th>Quando</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty"><p>Nenhuma obra ainda.</p><a class="button" href="/obras/nova">Registrar a primeira obra</a></div>`}
      </section>`,
    );
  });

  app.get("/conta", requireReady, (req, res) => {
    page(
      req,
      res,
      "Conta",
      `<section class="card">
        <h1>Conta</h1>
        <p>${esc(req.user.name)} · ${esc(req.user.email)}</p>
        <p>Segundo fator: ${req.user.totp_enabled ? "ativo" : "ainda não ativo"}</p>
        <p class="note">${esc(DISCLAIMER)}</p>
        <p><a href="/recuperar">Redefinir senha</a></p>
      </section>`,
    );
  });

  app.get("/obras/nova", requireReady, (req, res) => {
    page(
      req,
      res,
      "Registrar obra",
      `<section class="card">
        <h1>Registrar um arquivo</h1>
        <p class="note">${esc(fileKeepNote())}</p>
        <p class="note">${esc(uploadNote())}</p>
        <form id="form-obra" method="post" action="/obras" enctype="multipart/form-data">
          <label>Título da obra</label><input name="title" required>
          <label>Categoria</label>
          <select name="category">${CATEGORIES.map((c) => `<option>${esc(c)}</option>`).join("")}</select>
          <label>Arquivo</label><input id="arquivo-obra" name="file" type="file" required>
          <fieldset class="choice">
            <legend>O que guardar</legend>
            <label class="option"><input type="radio" name="guarda" value="cofre" checked>
              <span><strong>Guardar o arquivo original no cofre</strong><small>Além do hash, o arquivo fica no cofre da obra. Cada novo item recebe o seu SHA-256.</small></span></label>
            <label class="option"><input type="radio" name="guarda" value="hash">
              <span><strong>Registrar só o hash</strong><small>O SHA-256 é registrado e carimbado. O arquivo não fica guardado.</small></span></label>
          </fieldset>
          <input type="hidden" id="sha256-obra" name="sha256_client">
          <p>SHA-256 calculado no navegador:</p>
          <p id="hash-obra" class="mono muted">Escolha o arquivo.</p>
          <button type="submit">Registrar</button>
        </form>
      </section>`,
    );
  });

  app.post("/obras", requireReady, upload.single("file"), async (req, res) => {
    const title = String(req.body.title || "").trim();
    const category = String(req.body.category || "").trim();
    const clientHash = String(req.body.sha256_client || "").trim().toLowerCase();
    const inspected = inspectUpload(req.file, "work", config.maxUploadBytes);
    if (!title || !CATEGORIES.includes(category) || !inspected.ok) {
      return page(req, res, "Registrar obra", `<p class="bad">${esc(inspected.reason || "Preencha título, categoria e arquivo.")}</p>`, 400);
    }
    const serverHash = hashBuffer(req.file.buffer);
    if (!/^[a-f0-9]{64}$/.test(clientHash) || clientHash !== serverHash) {
      return page(req, res, "Registrar obra", `<p class="bad">O hash do navegador não confere com o arquivo recebido.</p>`, 400);
    }
    const keepFile = String(req.body.guarda || "cofre") !== "hash";
    const workId = id("obr_");
    const versionId = id("ver_");
    let stored = null;
    if (keepFile) {
      stored = path.join(config.uploadDir, req.user.tenant_id, `${versionId}_${inspected.filename}`);
      fs.mkdirSync(path.dirname(stored), { recursive: true });
      fs.writeFileSync(stored, req.file.buffer);
    }
    const now = nowIso();
    db.prepare(
      `INSERT INTO works (id, tenant_id, title, category, created_by, created_at, file_kept, file_decision_open)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
    ).run(workId, req.user.tenant_id, title, category, req.user.id, now, keepFile ? 1 : 0);
    db.prepare(
      `INSERT INTO work_versions
        (id, work_id, tenant_id, filename, mime, size, sha256_client, sha256_server, hash_match, storage_path, upload_check, virus_scan, registered_at, added_by, file_kept, item_note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      versionId,
      workId,
      req.user.tenant_id,
      inspected.filename,
      req.file.mimetype,
      req.file.size,
      clientHash,
      serverHash,
      stored,
      inspected.uploadCheck,
      inspected.virusScan,
      now,
      req.user.id,
      keepFile ? 1 : 0,
      "Registro inicial",
    );
    recordAccess(db, req.user, workId, "registrou a obra", keepFile ? "arquivo original guardado no cofre" : "registrado só o hash");
    const event = appendEvent(db, {
      tenantId: req.user.tenant_id,
      workId,
      type: "arquivo_registrado",
      payload: { versionId, sha256: serverHash, filename: inspected.filename, category },
      actorUserId: req.user.id,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "work_version",
      subjectId: versionId,
      sha256: serverHash,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
    audit(db, { tenantId: req.user.tenant_id, actorUserId: req.user.id, action: "obra_registrada", detail: { workId } });
    res.redirect(`/obras/${workId}`);
  });

  app.get("/obras/:id", requireReady, (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    recordAccess(db, req.user, work.id, "abriu a obra");
    const items = vaultItems(db, work.id);
    const version = items[0];
    const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'work_version' AND subject_id = ?").get(version.id);
    const contracts = db.prepare("SELECT * FROM contracts WHERE work_id = ? ORDER BY created_at DESC").all(work.id);
    const accesses = listAccess(db, work.id);
    const names = userNames(db);
    const keptCount = items.filter((item) => item.file_kept === 1 && item.storage_path).length;
    page(
      req,
      res,
      work.title,
      `<section class="card hero-card work-head">
        <div class="work-head-top">
          <div>
            <p class="eyebrow">Obra · ${esc(work.category)}</p>
            <h1>${esc(work.title)}</h1>
            <p class="muted">Registrada em ${esc(formatWhen(work.created_at))}</p>
          </div>
          ${keptCount > 0 ? '<span class="pill ok-pill">Arquivo original guardado no cofre</span>' : '<span class="pill">só o hash registrado</span>'}
        </div>
        <dl class="facts">
          <div><dt>Arquivo do registro</dt><dd>${esc(version.filename)}</dd></div>
          <div><dt>Itens no cofre</dt><dd>${items.length}</dd></div>
          <div><dt>Verificação do envio</dt><dd>${esc(uploadCheckLabel(version.upload_check))}</dd></div>
          <div><dt>Antivírus real</dt><dd>pendente nesta versão</dd></div>
        </dl>
        ${hashHtml("SHA-256 do registro", version.sha256_server)}
        ${stampHtml(stamp)}
        <nav class="subnav" aria-label="Seções da obra">
          <a href="/obras/${esc(work.id)}/linha-do-tempo">Linha do tempo</a>
          <a href="/obras/${esc(work.id)}/conferir">Conferir arquivo</a>
          <a href="#cofre">Cofre</a>
          <a href="#acessos">Quem acessou</a>
        </nav>
      </section>
      <section class="card" id="cofre">
        <h2>Cofre da obra</h2>
        <p class="note">${esc(fileKeepNote())}</p>
        <p>${items.length} ${items.length === 1 ? "item" : "itens"} · ${keptCount} com o arquivo original guardado</p>
        <div class="table-wrap"><table class="stack vault-table">
          <thead><tr><th>Item</th><th>SHA-256 gerado</th><th>Arquivo original</th><th>Quem adicionou</th><th>Quando</th></tr></thead>
          <tbody>
          ${items
            .map(
              (item, index) => `<tr>
              <td data-label="Item"><strong>${esc(item.filename)}</strong><br><span class="muted">${esc(item.item_note || (index === 0 ? "Registro inicial" : "Item do cofre"))} · ${esc(formatBytes(item.size))}</span></td>
              <td data-label="SHA-256 gerado" class="mono hash-cell">${esc(item.sha256_server)}</td>
              <td data-label="Arquivo original">${
                item.file_kept === 1 && item.storage_path
                  ? `<a class="mini-button" href="/obras/${esc(work.id)}/cofre/${esc(item.id)}/arquivo">Baixar</a>`
                  : '<span class="muted">não guardado</span>'
              }</td>
              <td data-label="Quem adicionou">${esc(names.get(item.added_by) || "—")}</td>
              <td data-label="Quando" class="when">${esc(formatWhen(item.registered_at))}</td>
            </tr>`,
            )
            .join("")}
          </tbody>
        </table></div>
        <h3>Adicionar item ao cofre</h3>
        <p class="note">Ao entrar um novo item, o sistema gera o SHA-256 dele, guarda o arquivo no cofre e registra o item na linha do tempo com carimbo.</p>
        <form id="form-cofre" method="post" action="/obras/${esc(work.id)}/cofre" enctype="multipart/form-data">
          <label>Descrição do item, se quiser</label><input name="note" maxlength="120" placeholder="Ex.: versão revisada">
          <label>Arquivo</label><input id="arquivo-cofre" name="file" type="file" required>
          <input type="hidden" id="sha256-cofre" name="sha256_client">
          <p id="hash-cofre" class="mono muted">Escolha o arquivo.</p>
          <button type="submit">Adicionar ao cofre</button>
        </form>
      </section>
      <section class="card" id="acessos">
        <h2>Quem acessou esta obra</h2>
        <p class="note">Registra quem acessou, quando e o que fez. Aparece para quem tem acesso à obra. Este registro só recebe acréscimos.</p>
        <div class="table-wrap"><table class="stack access-table">
          <thead><tr><th>Quem</th><th>Quando</th><th>Ação</th></tr></thead>
          <tbody>
          ${accesses
            .map(
              (a) => `<tr><td data-label="Quem">${esc(a.name)}</td><td data-label="Quando" class="when">${esc(formatWhen(a.accessed_at))}</td><td data-label="Ação">${esc(a.action)}${a.detail ? ` <span class="muted">· ${esc(a.detail)}</span>` : ""}</td></tr>`,
            )
            .join("")}
          </tbody>
        </table></div>
      </section>
      <section class="card">
        <h2>Cadeia de tratativa</h2>
        <form method="post" action="/obras/${esc(work.id)}/tratativa">
          <label>Conteúdo</label><textarea name="content" required></textarea>
          <label>Fato</label><textarea name="fact" required></textarea>
          <label><input type="checkbox" name="started_outside" value="1"> A tratativa começou fora da plataforma</label>
          <button type="submit">Registrar início da tratativa</button>
        </form>
      </section>
      <section class="card">
        <h2>Contratos</h2>
        <p><a class="button" href="/obras/${esc(work.id)}/contratos/novo">Novo contrato</a></p>
        ${contracts.map((c) => `<p><a href="/contratos/${esc(c.id)}">${esc(c.title)}</a> · ${esc(statusLabel(c.status))}</p>`).join("") || "<p>Nenhuma contrato ainda.</p>".replace("Nenhuma contrato", "Nenhum contrato")}
      </section>`,
    );
  });

  app.post("/obras/:id/cofre", requireReady, upload.single("file"), async (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    const inspected = inspectUpload(req.file, "work", config.maxUploadBytes);
    if (!inspected.ok) return page(req, res, work.title, `<p class="bad">${esc(inspected.reason)}</p>`, 400);
    const serverHash = hashBuffer(req.file.buffer);
    const clientHash = String(req.body.sha256_client || "").trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(clientHash) || clientHash !== serverHash) {
      return page(req, res, work.title, `<p class="bad">O hash do navegador não confere com o arquivo recebido.</p>`, 400);
    }
    const versionId = id("ver_");
    const stored = path.join(config.uploadDir, req.user.tenant_id, `${versionId}_${inspected.filename}`);
    fs.mkdirSync(path.dirname(stored), { recursive: true });
    fs.writeFileSync(stored, req.file.buffer);
    const note = String(req.body.note || "").trim().slice(0, 120) || "Item do cofre";
    db.prepare(
      `INSERT INTO work_versions
        (id, work_id, tenant_id, filename, mime, size, sha256_client, sha256_server, hash_match, storage_path, upload_check, virus_scan, registered_at, added_by, file_kept, item_note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 1, ?)`,
    ).run(
      versionId,
      work.id,
      req.user.tenant_id,
      inspected.filename,
      req.file.mimetype,
      req.file.size,
      clientHash,
      serverHash,
      stored,
      inspected.uploadCheck,
      inspected.virusScan,
      nowIso(),
      req.user.id,
      note,
    );
    db.prepare("UPDATE works SET file_kept = 1 WHERE id = ?").run(work.id);
    const event = appendEvent(db, {
      tenantId: req.user.tenant_id,
      workId: work.id,
      type: "item_adicionado_cofre",
      payload: { versionId, sha256: serverHash, filename: inspected.filename, note },
      actorUserId: req.user.id,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "work_version",
      subjectId: versionId,
      sha256: serverHash,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
    recordAccess(db, req.user, work.id, "adicionou item ao cofre", inspected.filename);
    audit(db, { tenantId: req.user.tenant_id, actorUserId: req.user.id, action: "item_cofre", detail: { workId: work.id, versionId } });
    res.redirect(`/obras/${work.id}?aviso=${encodeURIComponent("Item adicionado ao cofre. O SHA-256 foi gerado e registrado.")}#cofre`);
  });

  app.get("/obras/:id/cofre/:itemId/arquivo", requireReady, (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    const item = db.prepare("SELECT * FROM work_versions WHERE id = ? AND work_id = ?").get(req.params.itemId, work.id);
    if (!item || item.file_kept !== 1 || !item.storage_path || !fs.existsSync(item.storage_path)) {
      return page(req, res, work.title, `<p class="bad">Este item não tem arquivo original guardado no cofre.</p>`, 404);
    }
    recordAccess(db, req.user, work.id, "baixou arquivo do cofre", item.filename);
    res.download(item.storage_path, item.filename);
  });

  app.post("/obras/:id/tratativa", requireReady, async (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    const content = String(req.body.content || "").trim();
    const fact = String(req.body.fact || "").trim();
    if (!content || !fact) return page(req, res, work.title, `<p class="bad">Informe o conteúdo e o fato.</p>`, 400);
    const chainId = id("tr_");
    db.prepare(
      `INSERT INTO treatment_chains (id, tenant_id, work_id, content, fact, started_outside, registered_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(chainId, req.user.tenant_id, work.id, content, fact, req.body.started_outside === "1" ? 1 : 0, req.user.id, nowIso());
    const event = appendEvent(db, {
      tenantId: req.user.tenant_id,
      workId: work.id,
      type: "tratativa_iniciada",
      payload: { chainId, content, fact, startedOutside: req.body.started_outside === "1" },
      actorUserId: req.user.id,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
    res.redirect(`/obras/${work.id}/linha-do-tempo`);
  });

  app.get("/obras/:id/linha-do-tempo", requireReady, (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    recordView(db, { tenantId: req.user.tenant_id, workId: work.id, userId: req.user.id });
    recordAccess(db, req.user, work.id, "abriu a linha do tempo");
    const events = listEvents(db, work.id);
    const views = listViews(db, work.id);
    const chain = verifyChain(db, work.id);
    const eventHtml = events
      .map((event) => {
        const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'timeline_event' AND subject_id = ?").get(event.id);
        return `<article class="card">
          <p><span class="pill">Evento ${event.seq}</span> ${esc(eventLabel(event.type))}</p>
          <p class="muted">${esc(formatWhen(event.created_at))}</p>
          <p>Hash do evento: <span class="mono">${esc(event.event_hash)}</span></p>
          <p>Hash do evento anterior: <span class="mono">${esc(event.prev_hash)}</span></p>
          ${stampHtml(stamp)}
        </article>`;
      })
      .join("");
    page(
      req,
      res,
      "Linha do tempo",
      `<section class="card">
        <h1>Linha do tempo · ${esc(work.title)}</h1>
        <p>Encadeamento: ${chain.ok ? '<span class="ok">confere</span>' : '<span class="bad">não confere</span>'}</p>
        <p class="note">Os eventos só são acrescentados. Ninguém edita nem apaga um evento.</p>
      </section>
      ${eventHtml}
      <section class="card">
        <h2>Quem viu esta linha do tempo</h2>
        <p class="note">Esta trilha só aparece para quem está autenticado.</p>
        <div class="table-wrap"><table class="stack"><thead><tr><th>Pessoa</th><th>Quando</th></tr></thead><tbody>
          ${views.map((v) => `<tr><td data-label="Pessoa">${esc(v.name)}</td><td data-label="Quando" class="when">${esc(formatWhen(v.viewed_at))}</td></tr>`).join("")}</tbody></table></div>
      </section>`,
    );
  });

  app.get("/obras/:id/conferir", requireReady, (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    recordAccess(db, req.user, work.id, "abriu a conferência do arquivo");
    page(
      req,
      res,
      "Conferir arquivo",
      `<section class="card">
        <h1>Conferir arquivo</h1>
        <p>Envie o arquivo para comparar o hash e validar o token do carimbo e a cadeia.</p>
        <form id="form-conferir" method="post" action="/obras/${esc(work.id)}/conferir" enctype="multipart/form-data">
          <label>Arquivo</label><input id="arquivo-conferir" name="file" type="file" required>
          <input type="hidden" id="sha256-conferir" name="sha256_client">
          <p id="hash-conferir" class="mono muted">Escolha o arquivo.</p>
          <button type="submit">Conferir</button>
        </form>
      </section>`,
    );
  });

  app.post("/obras/:id/conferir", requireReady, upload.single("file"), (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    const inspected = inspectUpload(req.file, "work", config.maxUploadBytes);
    if (!inspected.ok) return page(req, res, "Conferir arquivo", `<p class="bad">${esc(inspected.reason)}</p>`, 400);
    const items = vaultItems(db, work.id);
    const serverHash = hashBuffer(req.file.buffer);
    const version = items.find((item) => item.sha256_server === serverHash) || items[0];
    const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'work_version' AND subject_id = ?").get(version.id);
    recordAccess(db, req.user, work.id, "conferiu um arquivo", String(inspected.filename || ""));
    const clientHash = String(req.body.sha256_client || "").trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(clientHash) || clientHash !== serverHash) {
      return page(req, res, "Conferir arquivo", `<p class="bad">O hash do navegador não confere com o arquivo recebido.</p>`, 400);
    }
    const hashOk = serverHash === version.sha256_server;
    let tokenOk = false;
    if (stamp?.status === "stamped" && stamp.token_b64 && stamp.chain_pem) {
      tokenOk = verifyStamp({
        tokenB64: stamp.token_b64,
        sha256Hex: serverHash,
        chainPem: stamp.chain_pem,
        pkiDir: config.pkiDir,
      }).ok;
    }
    const ok = hashOk && tokenOk;
    page(
      req,
      res,
      "Conferir arquivo",
      `<section class="card">
        <h1>${ok ? '<span class="ok">confere</span>' : '<span class="bad">não confere</span>'}</h1>
        <p>Hash do arquivo enviado: <span class="mono">${esc(serverHash)}</span></p>
        <p>Hash registrado${items.length > 1 ? " (item do cofre comparado)" : ""}: <span class="mono">${esc(version.sha256_server)}</span></p>
        ${version.file_kept === 1 && version.storage_path ? storedFileHtml(version, serverHash) : ""}
        <p>Token do carimbo: ${tokenOk ? "válido para este hash e esta cadeia" : "não validou para este arquivo"}</p>
        ${stampHtml(stamp)}
        <p><a href="/obras/${esc(work.id)}">Voltar à obra</a></p>
      </section>`,
    );
  });

  app.get("/obras/:id/contratos/novo", requireReady, (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    recordAccess(db, req.user, work.id, "abriu o novo contrato");
    page(
      req,
      res,
      "Novo contrato",
      `<section class="card">
        <h1>Novo contrato</h1>
        <p class="note">${esc(signatureNote(integrations.signature.simulated))}</p>
        <p class="note">${esc(uploadNote())}</p>
        <form id="form-contrato" method="post" action="/obras/${esc(work.id)}/contratos" enctype="multipart/form-data">
          <label>Título</label><input name="title" required>
          <label>Arquivo do contrato</label><input id="arquivo-contrato" name="file" type="file" required>
          <input type="hidden" id="sha256-contrato" name="sha256_client">
          <p id="hash-contrato" class="mono muted">Escolha o arquivo.</p>
          <label>Nome de quem assina</label><input name="signer_name" required>
          <label>E-mail de quem assina</label><input name="signer_email" type="email" required>
          ${signatureChoiceHtml(db, req.user.tenant_id)}
          <button type="submit">Guardar contrato</button>
        </form>
      </section>`,
    );
  });

  app.post("/obras/:id/contratos", requireReady, upload.single("file"), async (req, res) => {
    const work = ownedWork(db, req.user, req.params.id);
    if (!work) return notFound(req, res, page);
    const inspected = inspectUpload(req.file, "contract", config.maxUploadBytes);
    const clientHash = String(req.body.sha256_client || "").trim().toLowerCase();
    if (!inspected.ok) return page(req, res, "Novo contrato", `<p class="bad">${esc(inspected.reason)}</p>`, 400);
    const serverHash = hashBuffer(req.file.buffer);
    if (clientHash !== serverHash) {
      return page(req, res, "Novo contrato", `<p class="bad">O hash do navegador não confere com o arquivo recebido.</p>`, 400);
    }
    const enabled = enabledIntegrations(db, req.user.tenant_id);
    const requested = String(req.body.signature_provider || "").trim();
    let provider = requested || (enabled.find((p) => p.key === "advsign") || enabled[0] || { key: "advsign" }).key;
    if (!enabled.some((p) => p.key === provider)) {
      return page(req, res, "Novo contrato", `<p class="bad">Esta plataforma de assinatura não está habilitada. Escolha outra ou habilite em Integrações.</p><p><a href="/integracoes">Abrir integrações</a></p>`, 400);
    }
    const contractId = id("ctr_");
    const stored = path.join(config.uploadDir, req.user.tenant_id, `${contractId}_${inspected.filename}`);
    fs.mkdirSync(path.dirname(stored), { recursive: true });
    fs.writeFileSync(stored, req.file.buffer);
    db.prepare(
      `INSERT INTO contracts (id, tenant_id, work_id, title, filename, sha256, storage_path, status, created_by, created_at, signature_provider)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'rascunho', ?, ?, ?)`,
    ).run(contractId, req.user.tenant_id, work.id, String(req.body.title || "").trim(), inspected.filename, serverHash, stored, req.user.id, nowIso(), provider);
    recordAccess(db, req.user, work.id, "criou um contrato", String(req.body.title || "").trim());
    db.prepare("INSERT INTO contract_signers (id, contract_id, name, email, status) VALUES (?, ?, ?, ?, 'pendente')").run(
      id("sig_"),
      contractId,
      String(req.body.signer_name || "").trim(),
      String(req.body.signer_email || "").trim().toLowerCase(),
    );
    const event = appendEvent(db, {
      tenantId: req.user.tenant_id,
      workId: work.id,
      type: "contrato_criado",
      payload: { contractId, sha256: serverHash, title: String(req.body.title || "").trim() },
      actorUserId: req.user.id,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
    res.redirect(`/contratos/${contractId}`);
  });

  app.get("/contratos/:id", requireReady, (req, res) => {
    const contract = ownedContract(db, req.user, req.params.id);
    if (!contract) return notFound(req, res, page);
    const signers = db.prepare("SELECT * FROM contract_signers WHERE contract_id = ?").all(contract.id);
    const notifications = db.prepare("SELECT * FROM notifications WHERE contract_id = ? ORDER BY created_at DESC").all(contract.id);
    const chosen = providerLabel(db, req.user.tenant_id, contract.signature_provider || "advsign");
    const signedReport = parseJson(contract.signature_report_json);
    const receivedOutside = signedReport.receivedOutside === true;
    const open = contract.status === "rascunho" || contract.status === "aguardando_assinatura";
    recordAccess(db, req.user, contract.work_id, "abriu um contrato", contract.title);
    page(
      req,
      res,
      contract.title,
      `<section class="card">
        <h1>${esc(contract.title)}</h1>
        <p>Status: ${esc(receivedOutside ? `arquivo assinado fora recebido (${chosen.name})` : statusLabel(contract.status))}</p>
        ${hashHtml("SHA-256 do arquivo guardado", contract.sha256)}
        <div class="signature-box">
          <p><strong>Plataforma de assinatura:</strong> ${esc(chosen.name)}
            ${chosen.external ? "" : chosen.icp ? '<span class="pill">com certificado ICP-Brasil</span>' : '<span class="pill">sem certificado ICP-Brasil</span>'}</p>
          <p class="note">${chosen.external ? "Fluxo de outra plataforma, simulado nesta versão. Nenhum fornecedor é chamado." : "Fluxo simulado nesta versão. Nenhum fornecedor é chamado."}</p>
        </div>
        <p class="note">${esc(signatureNote(integrations.signature.simulated))}</p>
        ${contract.signed_sha256 ? `<p>SHA-256 da cópia assinada guardada: <span class="mono">${esc(contract.signed_sha256)}</span></p>` : ""}
        ${receivedOutside ? `<p class="note">Arquivo recebido: ${esc(signedReport.filename || "")} · recebido em ${esc(formatWhen(signedReport.receivedAt))}. O SHA-256 acima é deste arquivo, como foi recebido.</p>` : ""}
        <p>Quem assina: ${signers.map((s) => `${esc(s.name)} · ${esc(s.status)}`).join("; ")}</p>
        ${chosen.external
          ? open
            ? `<div class="external-signed">
          <h2>Receber contrato assinado fora</h2>
          <p class="note">Se o contrato foi assinado em ${esc(chosen.name)}, envie aqui o arquivo assinado. A Proteção Intelectual guarda o arquivo e registra o SHA-256 dele. Nesta versão o recebimento é simulado e nenhum fornecedor é chamado.</p>
          <form id="form-assinado-fora" method="post" action="/contratos/${esc(contract.id)}/assinado-fora" enctype="multipart/form-data">
            <label>Arquivo assinado fora</label><input id="arquivo-assinado-fora" name="file" type="file" required>
            <input type="hidden" id="sha256-assinado-fora" name="sha256_client">
            <p id="hash-assinado-fora" class="mono muted">Escolha o arquivo.</p>
            <button type="submit">Guardar arquivo assinado fora</button>
          </form>
        </div>`
            : ""
          : `${contract.status === "rascunho" || contract.status === "aguardando_assinatura" ? `<form method="post" action="/contratos/${esc(contract.id)}/assinar"><button type="submit">Enviar para assinatura simulada (${esc(chosen.name)})</button></form>` : ""}
        ${contract.status === "aguardando_assinatura" ? `<form method="post" action="/contratos/${esc(contract.id)}/concluir-assinatura"><button type="submit">Concluir assinatura simulada</button></form>` : ""}`}
      </section>
      <section class="card">
        <h2>Notificações</h2>
        <form method="post" action="/contratos/${esc(contract.id)}/notificacoes">
          <label>Assunto</label><input name="subject" required>
          <label>Texto</label><textarea name="body" required></textarea>
          <label>Nome de quem recebe</label><input name="recipient_name" required>
          <label>E-mail de quem recebe</label><input name="recipient_email" type="email" required>
          <label>Telefone, se houver</label><input name="recipient_phone">
          <label><input type="checkbox" name="channel_email" value="1" checked> E-mail</label>
          <label><input type="checkbox" name="channel_sms" value="1"> SMS</label>
          <button type="submit">Preparar notificação</button>
        </form>
        ${notifications.map((n) => `<p><a href="/notificacoes/${esc(n.id)}">${esc(n.subject)}</a> · ${esc(statusLabel(n.status))}</p>`).join("")}
      </section>`,
    );
  });

  app.post("/contratos/:id/assinado-fora", requireReady, upload.single("file"), async (req, res) => {
    const contract = ownedContract(db, req.user, req.params.id);
    if (!contract) return notFound(req, res, page);
    const chosen = providerLabel(db, req.user.tenant_id, contract.signature_provider || "advsign");
    if (!chosen.external) {
      return page(req, res, contract.title, `<p class="bad">Este contrato não usa uma plataforma externa. Use a assinatura simulada da plataforma escolhida.</p>`, 400);
    }
    if (contract.status === "assinado") return res.redirect(`/contratos/${contract.id}`);
    const inspected = inspectUpload(req.file, "contract", config.maxUploadBytes);
    if (!inspected.ok) return page(req, res, contract.title, `<p class="bad">${esc(inspected.reason)}</p>`, 400);
    const serverHash = hashBuffer(req.file.buffer);
    const clientHash = String(req.body.sha256_client || "").trim().toLowerCase();
    if (clientHash && clientHash !== serverHash) {
      return page(req, res, contract.title, `<p class="bad">O hash do navegador não confere com o arquivo recebido.</p>`, 400);
    }
    const signedPath = path.join(config.uploadDir, req.user.tenant_id, `${contract.id}_assinado-fora_${inspected.filename}`);
    fs.mkdirSync(path.dirname(signedPath), { recursive: true });
    fs.writeFileSync(signedPath, req.file.buffer);
    const receivedAt = nowIso();
    db.prepare(
      `UPDATE contracts SET status = 'assinado', signed_sha256 = ?, signed_path = ?, signature_report_json = ? WHERE id = ?`,
    ).run(
      serverHash,
      signedPath,
      JSON.stringify({ simulated: true, receivedOutside: true, provider: chosen.key, filename: inspected.filename, signedHash: serverHash, receivedAt }),
      contract.id,
    );
    db.prepare("UPDATE contract_signers SET status = 'assinado fora' WHERE contract_id = ?").run(contract.id);
    const event = appendEvent(db, {
      tenantId: contract.tenant_id,
      workId: contract.work_id,
      type: "contrato_assinado_fora",
      payload: { contractId: contract.id, provider: chosen.key, signedSha256: serverHash, filename: inspected.filename, simulated: true },
      actorUserId: req.user.id,
    });
    await stampSubject(db, integrations, {
      tenantId: contract.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
    recordAccess(db, req.user, contract.work_id, "enviou contrato assinado fora", contract.title);
    audit(db, { tenantId: req.user.tenant_id, actorUserId: req.user.id, action: "contrato_assinado_fora", detail: { contractId: contract.id, signedSha256: serverHash } });
    res.redirect(`/contratos/${contract.id}?aviso=${encodeURIComponent("Arquivo assinado fora recebido. O SHA-256 dele foi registrado.")}`);
  });

  app.post("/contratos/:id/assinar", requireReady, async (req, res) => {
    const contract = ownedContract(db, req.user, req.params.id);
    if (!contract) return notFound(req, res, page);
    if (contract.envelope_id) return res.redirect(`/contratos/${contract.id}`);
    const signers = db.prepare("SELECT * FROM contract_signers WHERE contract_id = ?").all(contract.id);
    try {
      const envelope = await integrations.signature.createEnvelope({
        contractId: contract.id,
        externalRef: contract.id,
        signers,
      });
      db.prepare("UPDATE contracts SET status = 'aguardando_assinatura', envelope_id = ?, external_ref = ? WHERE id = ?").run(
        envelope.envelopeId,
        contract.id,
        contract.id,
      );
    } catch (error) {
      if (error.code === "PROVIDER_DOWN") {
        db.prepare("UPDATE contracts SET status = 'aguardando_assinatura' WHERE id = ?").run(contract.id);
      } else {
        throw error;
      }
    }
    res.redirect(`/contratos/${contract.id}`);
  });

  app.post("/contratos/:id/concluir-assinatura", requireReady, async (req, res) => {
    const contract = ownedContract(db, req.user, req.params.id);
    if (!contract) return notFound(req, res, page);
    if (contract.status === "assinado") return res.redirect(`/contratos/${contract.id}`);
    if (!contract.envelope_id) {
      try {
        const signers = db.prepare("SELECT * FROM contract_signers WHERE contract_id = ?").all(contract.id);
        const envelope = await integrations.signature.createEnvelope({
          contractId: contract.id,
          externalRef: contract.id,
          signers,
        });
        db.prepare("UPDATE contracts SET envelope_id = ?, external_ref = ?, status = 'aguardando_assinatura' WHERE id = ?").run(
          envelope.envelopeId,
          contract.id,
          contract.id,
        );
        contract.envelope_id = envelope.envelopeId;
      } catch (error) {
        if (error.code === "PROVIDER_DOWN") return res.redirect(`/contratos/${contract.id}?aviso=Aguardando assinatura`);
        throw error;
      }
    }
    const webhook = integrations.signature.buildWebhook({
      eventId: `evt_${contract.envelope_id}`,
      type: "envelope.completed",
      envelopeId: contract.envelope_id,
      contractId: contract.id,
    });
    await applyAdvSignWebhook(db, config, webhook.body, webhook.header);
    res.redirect(`/contratos/${contract.id}`);
  });

  app.post("/webhooks/advsign", async (req, res) => {
    const body = Buffer.isBuffer(req.body) ? req.body.toString("utf8") : String(req.body || "");
    const result = await applyAdvSignWebhook(db, config, body, req.get("AdvSign-Signature"));
    res.status(result.status).json(result.body);
  });

  app.post("/contratos/:id/notificacoes", requireReady, async (req, res) => {
    const contract = ownedContract(db, req.user, req.params.id);
    if (!contract) return notFound(req, res, page);
    const channels = [];
    if (req.body.channel_email === "1") channels.push("email");
    if (req.body.channel_sms === "1") channels.push("sms");
    if (channels.length === 0) channels.push("email");
    const notificationId = id("ntf_");
    db.prepare(
      `INSERT INTO notifications
        (id, tenant_id, contract_id, work_id, subject, body, recipient_name, recipient_email, recipient_phone, channels, status, public_code, created_by, created_at, send_idempotency_key)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'aguardando_aprovacao', ?, ?, ?, ?)`,
    ).run(
      notificationId,
      req.user.tenant_id,
      contract.id,
      contract.work_id,
      String(req.body.subject || "").trim(),
      String(req.body.body || "").trim(),
      String(req.body.recipient_name || "").trim(),
      String(req.body.recipient_email || "").trim().toLowerCase(),
      String(req.body.recipient_phone || "").trim(),
      JSON.stringify(channels),
      publicCode(),
      req.user.id,
      nowIso(),
      `send_${notificationId}`,
    );
    const event = appendEvent(db, {
      tenantId: req.user.tenant_id,
      workId: contract.work_id,
      type: "notificacao_preparada",
      payload: { notificationId, contractId: contract.id },
      actorUserId: req.user.id,
    });
    await stampSubject(db, integrations, {
      tenantId: req.user.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
    res.redirect(`/notificacoes/${notificationId}`);
  });

  app.get("/notificacoes/:id", requireReady, (req, res) => {
    const notification = ownedNotification(db, req.user, req.params.id);
    if (!notification) return notFound(req, res, page);
    const channels = db.prepare("SELECT * FROM notification_channels WHERE notification_id = ?").all(notification.id);
    page(
      req,
      res,
      notification.subject,
      `<section class="card">
        <h1>${esc(notification.subject)}</h1>
        <p>Status: ${esc(statusLabel(notification.status))}</p>
        <p>${esc(notification.body)}</p>
        <p>Destinatário: ${esc(notification.recipient_name)} · ${esc(notification.recipient_email)}</p>
        <p class="note">A notificação só sai depois de aprovada.</p>
        ${notification.status === "aguardando_aprovacao" ? `<form method="post" action="/notificacoes/${esc(notification.id)}/aprovar"><button type="submit">Aprovar e enviar</button></form>` : ""}
        ${notification.status === "aguardando_envio" ? `<form method="post" action="/notificacoes/${esc(notification.id)}/enviar"><button type="submit">Tentar envio de novo</button></form>` : ""}
        ${channels.map((c) => `<p>Canal ${esc(c.channel)}: ${esc(c.status)}</p>`).join("")}
        ${notification.status === "enviada" ? `<p><a href="/n/${esc(notification.public_code)}">Página pública</a> · <a href="/n/${esc(notification.public_code)}/relatorio">Relatório de evidências</a></p>` : ""}
      </section>`,
    );
  });

  app.post("/notificacoes/:id/aprovar", requireReady, async (req, res) => {
    if (!req.user.can_approve || !req.user.totp_enabled) {
      return page(req, res, "Notificação", `<p class="bad">Aprovar exige segundo fator ativo.</p>`, 403);
    }
    const notification = ownedNotification(db, req.user, req.params.id);
    if (!notification) return notFound(req, res, page);
    if (notification.status === "aguardando_aprovacao") {
      db.prepare("UPDATE notifications SET status = 'aprovada', approved_by = ?, approved_at = ? WHERE id = ?").run(
        req.user.id,
        nowIso(),
        notification.id,
      );
      audit(db, { tenantId: req.user.tenant_id, actorUserId: req.user.id, action: "notificacao_aprovada", detail: { id: notification.id } });
    }
    await sendNotification(db, integrations, notification.id);
    res.redirect(`/notificacoes/${notification.id}`);
  });

  app.post("/notificacoes/:id/enviar", requireReady, async (req, res) => {
    const notification = ownedNotification(db, req.user, req.params.id);
    if (!notification) return notFound(req, res, page);
    if (!["aprovada", "aguardando_envio", "enviada"].includes(notification.status)) {
      return page(req, res, "Notificação", `<p class="bad">A notificação ainda não foi aprovada.</p>`, 400);
    }
    await sendNotification(db, integrations, notification.id);
    res.redirect(`/notificacoes/${notification.id}`);
  });

  app.get("/n/:code", (req, res) => {
    if (tooManyPublic(db, req.ip || "local", config)) {
      return page(req, res, "Notificação", `<p class="bad">Muitas tentativas. Espere alguns minutos.</p>`, 429);
    }
    db.prepare("INSERT INTO public_attempts (ip, created_at) VALUES (?, ?)").run(req.ip || "local", nowIso());
    const notification = db.prepare("SELECT * FROM notifications WHERE public_code = ? AND status = 'enviada'").get(req.params.code);
    if (!notification) return page(req, res, "Notificação", `<p>Nada encontrado para este código.</p>`, 404);
    const channels = db.prepare("SELECT channel, status FROM notification_channels WHERE notification_id = ?").all(notification.id);
    page(
      req,
      res,
      "Notificação",
      `<section class="card">
        <h1>${esc(notification.subject)}</h1>
        <p>${esc(notification.body)}</p>
        <p>Destinatário: ${esc(maskName(notification.recipient_name))} · ${esc(maskEmail(notification.recipient_email))} ${notification.recipient_phone ? "· " + esc(maskPhone(notification.recipient_phone)) : ""}</p>
        ${channels.map((c) => `<p>Canal ${esc(c.channel)}: ${esc(c.status)}</p>`).join("")}
        <p><a href="/n/${esc(notification.public_code)}/relatorio">Relatório de evidências</a></p>
        <p class="note">${esc(DISCLAIMER)}</p>
      </section>`,
    );
  });

  app.get("/n/:code/relatorio", (req, res) => {
    if (tooManyPublic(db, req.ip || "local", config)) {
      return page(req, res, "Relatório", `<p class="bad">Muitas tentativas. Espere alguns minutos.</p>`, 429);
    }
    db.prepare("INSERT INTO public_attempts (ip, created_at) VALUES (?, ?)").run(req.ip || "local", nowIso());
    const notification = db.prepare("SELECT * FROM notifications WHERE public_code = ? AND status = 'enviada'").get(req.params.code);
    if (!notification) return page(req, res, "Relatório", `<p>Nada encontrado para este código.</p>`, 404);
    const stored = db.prepare("SELECT * FROM notification_reports WHERE notification_id = ?").get(notification.id);
    const report = stored ? JSON.parse(stored.report_json) : {};
    const workStamp = db
      .prepare(
        `SELECT t.* FROM timestamps t
         JOIN work_versions v ON v.id = t.subject_id
         WHERE t.subject_type = 'work_version' AND v.work_id = ?`,
      )
      .get(notification.work_id);
    page(
      req,
      res,
      "Relatório de evidências",
      `<section class="card">
        <h1>Relatório de evidências</h1>
        <p>Notificação: ${esc(notification.subject)}</p>
        <p>Envio: ${esc(report.origem || "envio simulado")}</p>
        <p>Hora do envio simulado: ${esc(formatWhen(report.sentAt || notification.sent_at || ""))}</p>
        <h2>Carimbo do registro da obra</h2>
        <p class="note">Este é o Carimbo ICP-Brasil do registro da obra, simulado nesta versão, e não se mistura com o envio da notificação.</p>
        ${stampHtml(workStamp)}
        <p>Destinatário: ${esc(maskName(notification.recipient_name))}</p>
      </section>`,
    );
  });

  if (config.isTest) {
    app.post("/teste/fornecedor", (req, res) => {
      setProviderAvailable(db, String(req.body.name), req.body.available === "1" || req.body.available === true);
      res.json({ ok: true });
    });
    app.post("/teste/reprocessar", async (req, res) => {
      await retryPending(db, integrations, config);
      res.json({ ok: true });
    });
  }

  app.use((req, res) => notFound(req, res, page));

  app.locals.db = db;
  app.locals.config = config;
  app.locals.integrations = integrations;
  app.locals.retryPending = () => retryPending(db, integrations, config);
  return app;
}

function requireLogin(ready) {
  return (req, res, next) => {
    if (!req.user) return res.redirect("/entrar");
    if (ready && req.user.pending2fa) return res.redirect("/segundo-fator");
    next();
  };
}

const requireReady = requireLogin(true);

function loadUser(db, req, config) {
  const sid = req.cookies?.pi_session;
  if (!sid) return null;
  const session = db.prepare("SELECT * FROM sessions WHERE id = ?").get(sid);
  if (!session) return null;
  const now = Date.now();
  if (new Date(session.expires_at).getTime() < now) {
    db.prepare("DELETE FROM sessions WHERE id = ?").run(sid);
    return null;
  }
  if (now - new Date(session.last_seen_at).getTime() > config.sessionIdleMs) {
    db.prepare("DELETE FROM sessions WHERE id = ?").run(sid);
    return null;
  }
  db.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?").run(nowIso(), sid);
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(session.user_id);
  if (!user) return null;
  return { ...user, sessionId: session.id, pending2fa: session.pending_2fa === 1 };
}

function startSession(db, res, config, userId, pending2fa) {
  const sid = randomToken();
  const now = Date.now();
  db.prepare(
    "INSERT INTO sessions (id, user_id, pending_2fa, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
  ).run(sid, userId, pending2fa ? 1 : 0, new Date(now).toISOString(), new Date(now).toISOString(), new Date(now + config.sessionMaxMs).toISOString());
  res.cookie("pi_session", sid, { httpOnly: true, sameSite: "lax", signed: false });
}

function tooManyLogins(db, email, ip, config) {
  const since = new Date(Date.now() - config.loginWindowMs).toISOString();
  const byEmail = db
    .prepare("SELECT COUNT(*) AS n FROM login_attempts WHERE success = 0 AND created_at >= ? AND email = ?")
    .get(since, email);
  const byIp = db
    .prepare("SELECT COUNT(*) AS n FROM login_attempts WHERE success = 0 AND created_at >= ? AND ip = ?")
    .get(since, ip);
  return byEmail.n >= config.loginMaxAttempts || byIp.n >= config.loginIpMaxAttempts;
}

function tooManyTotp(db, userId, ip, config) {
  const since = new Date(Date.now() - config.totpWindowMs).toISOString();
  const byUser = db
    .prepare("SELECT COUNT(*) AS n FROM totp_attempts WHERE success = 0 AND created_at >= ? AND user_id = ?")
    .get(since, userId);
  const byIp = db
    .prepare("SELECT COUNT(*) AS n FROM totp_attempts WHERE success = 0 AND created_at >= ? AND ip = ?")
    .get(since, ip);
  return byUser.n >= config.totpMaxAttempts || byIp.n >= config.totpIpMaxAttempts;
}

function recordTotpAttempt(db, userId, ip, success) {
  db.prepare("INSERT INTO totp_attempts (user_id, ip, success, created_at) VALUES (?, ?, ?, ?)").run(
    userId,
    ip,
    success ? 1 : 0,
    nowIso(),
  );
}

function rejectIfTotpLimited(db, req, res, page, config) {
  if (!tooManyTotp(db, req.user.id, req.ip || "local", config)) return false;
  page(req, res, "Segundo fator", `<p class="bad">Muitas tentativas. Espere alguns minutos.</p>`, 429);
  return true;
}

function tooManyPublic(db, ip, config) {
  const since = new Date(Date.now() - config.publicPageWindowMs).toISOString();
  const row = db.prepare("SELECT COUNT(*) AS n FROM public_attempts WHERE ip = ? AND created_at >= ?").get(ip, since);
  return row.n >= config.publicPageMaxAttempts;
}

function ownedWork(db, user, workId) {
  return db.prepare("SELECT * FROM works WHERE id = ? AND tenant_id = ?").get(workId, user.tenant_id);
}

function ownedContract(db, user, contractId) {
  return db.prepare("SELECT * FROM contracts WHERE id = ? AND tenant_id = ?").get(contractId, user.tenant_id);
}

function ownedNotification(db, user, notificationId) {
  return db.prepare("SELECT * FROM notifications WHERE id = ? AND tenant_id = ?").get(notificationId, user.tenant_id);
}

function notFound(req, res, page) {
  page(req, res, "Não encontrado", `<p>Não encontrado.</p>`, 404);
}

function stampHtml(stamp) {
  if (!stamp) return "<p>Carimbo: ainda não pedido.</p>";
  if (stamp.status !== "stamped") {
    return `<p>Carimbo: <strong>aguardando</strong>. A hora do registro foi guardada: ${esc(stamp.registered_at)}</p>`;
  }
  const simulated = String(stamp.authority || "").includes("simulacao") || String(stamp.authority || "").includes("Demo");
  return `<div class="stamp">
    <p class="stamp-title"><span class="pill stamp-pill">Carimbo ICP-Brasil</span>${simulated ? ' <span class="muted">simulado nesta versão</span>' : ""}</p>
    <p>${esc(timestampNote(simulated))}</p>
    <p>Algoritmo: ${esc(stamp.algorithm)}</p>
    <p>Hora do registro: ${esc(formatWhen(stamp.registered_at))}</p>
    <p>Hora do carimbo: ${esc(formatWhen(stamp.stamped_at))}</p>
    <p>Número de série: ${esc(stamp.serial)}</p>
    ${hashHtml("Hash carimbado", stamp.sha256)}
  </div>`;
}

function demoAccountsHtml(db) {
  const accounts = listDemoSecrets(db);
  return `<section class="card">
    <h2>Contas fictícias da demonstração</h2>
    <div class="demo-accounts">
      ${accounts
        .map(
          (account) => `<div>
            <p><strong>${esc(account.name)}</strong> · ${esc(account.email)}</p>
            <p>Senha: <span class="mono">${esc(account.password)}</span></p>
            <p>Código atual do segundo fator: <span class="mono">${esc(account.secret ? totpCode(account.secret) : "")}</span></p>
          </div>`,
        )
        .join("")}
    </div>
  </section>`;
}

async function stampSubject(db, integrations, { tenantId, subjectType, subjectId, sha256 }) {
  const key = `${subjectType}:${subjectId}:${sha256}`;
  const existing = db.prepare("SELECT * FROM timestamps WHERE idempotency_key = ?").get(key);
  if (existing?.status === "stamped") return existing;
  const registeredAt = existing?.registered_at || nowIso();
  if (!existing) {
    db.prepare(
      `INSERT INTO timestamps
        (id, tenant_id, subject_type, subject_id, sha256, algorithm, registered_at, status, idempotency_key)
       VALUES (?, ?, ?, ?, ?, 'SHA-256', ?, 'aguardando', ?)`,
    ).run(id("stp_"), tenantId, subjectType, subjectId, sha256, registeredAt, key);
  }
  try {
    const stamped = await integrations.timestamp.stamp({ sha256 });
    db.prepare(
      `UPDATE timestamps SET token_b64 = ?, stamped_at = ?, serial = ?, authority = ?, chain_pem = ?, status = 'stamped'
       WHERE idempotency_key = ?`,
    ).run(stamped.tokenB64, stamped.stampedAt, stamped.serial, stamped.authority, stamped.chainPem, key);
  } catch (error) {
    if (error.code !== "PROVIDER_DOWN") throw error;
    db.prepare("UPDATE timestamps SET status = 'aguardando' WHERE idempotency_key = ?").run(key);
  }
  return db.prepare("SELECT * FROM timestamps WHERE idempotency_key = ?").get(key);
}

async function applyAdvSignWebhook(db, config, body, header) {
  const checked = verifyAdvSignSignature({
    header,
    body,
    secret: config.advsignWebhookSecret,
    maxAgeSec: config.webhookMaxAgeSec,
  });
  if (!checked.ok) return { status: 401, body: { ok: false, reason: checked.reason } };
  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return { status: 400, body: { ok: false, reason: "aviso inválido" } };
  }
  const eventId = String(payload.id || "");
  if (!eventId) return { status: 400, body: { ok: false, reason: "aviso sem identificador" } };
  const seen = db.prepare("SELECT id FROM webhook_events WHERE provider = 'advsign' AND event_id = ?").get(eventId);
  if (seen) return { status: 409, body: { ok: false, reason: "aviso repetido" } };
  db.prepare("INSERT INTO webhook_events (id, provider, event_id, received_at, payload_hash) VALUES (?, 'advsign', ?, ?, ?)").run(
    id("wh_"),
    eventId,
    nowIso(),
    checked.payloadHash,
  );
  if (payload.type === "envelope.completed") {
    const contract = db.prepare("SELECT * FROM contracts WHERE id = ? OR envelope_id = ?").get(payload.external_ref, payload.envelope_id);
    if (contract && contract.status !== "assinado") {
      const original = fs.readFileSync(contract.storage_path);
      const signed = Buffer.concat([original, Buffer.from(`\n% PI-DEMO-ASSINATURA-SIMULADA ${contract.id}\n`)]);
      const signedPath = `${contract.storage_path}.assinado`;
      fs.writeFileSync(signedPath, signed);
      const signedHash = sha256Hex(signed);
      db.prepare(
        `UPDATE contracts SET status = 'assinado', signed_sha256 = ?, signed_path = ?, signature_report_json = ? WHERE id = ?`,
      ).run(signedHash, signedPath, JSON.stringify({ simulated: true, envelopeId: contract.envelope_id, signedHash }), contract.id);
      db.prepare("UPDATE contract_signers SET status = 'assinado' WHERE contract_id = ?").run(contract.id);
      const event = appendEvent(db, {
        tenantId: contract.tenant_id,
        workId: contract.work_id,
        type: "contrato_assinado",
        payload: { contractId: contract.id, signedSha256: signedHash, simulated: true },
        actorUserId: null,
      });
      const integrations = createIntegrations({ db, config, pki: ensureDemoPki(config.pkiDir) });
      await stampSubject(db, integrations, {
        tenantId: contract.tenant_id,
        subjectType: "timeline_event",
        subjectId: event.id,
        sha256: event.eventHash,
      });
    }
  }
  return { status: 200, body: { ok: true } };
}

async function sendNotification(db, integrations, notificationId) {
  const notification = db.prepare("SELECT * FROM notifications WHERE id = ?").get(notificationId);
  if (!notification) return;
  if (notification.status === "enviada") return;
  if (!["aprovada", "aguardando_envio"].includes(notification.status)) return;
  const channels = JSON.parse(notification.channels);
  try {
    const result = await integrations.notify.send({ notificationId, channels });
    const existing = db.prepare("SELECT COUNT(*) AS n FROM notification_channels WHERE notification_id = ?").get(notificationId).n;
    if (existing === 0) {
      for (const channel of result.channels) {
        db.prepare(
          "INSERT INTO notification_channels (id, notification_id, channel, status, provider_ref, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        ).run(id("nch_"), notificationId, channel.channel, channel.status, channel.providerRef, result.sentAt);
      }
    }
    db.prepare("UPDATE notifications SET status = 'enviada', sent_at = ? WHERE id = ?").run(result.sentAt, notificationId);
    db.prepare(
      "INSERT OR REPLACE INTO notification_reports (notification_id, report_json, stored_at) VALUES (?, ?, ?)",
    ).run(notificationId, JSON.stringify(result.report), nowIso());
    const event = appendEvent(db, {
      tenantId: notification.tenant_id,
      workId: notification.work_id,
      type: "notificacao_enviada",
      payload: { notificationId, simulated: true },
      actorUserId: notification.approved_by,
    });
    await stampSubject(db, integrations, {
      tenantId: notification.tenant_id,
      subjectType: "timeline_event",
      subjectId: event.id,
      sha256: event.eventHash,
    });
  } catch (error) {
    if (error.code === "PROVIDER_DOWN") {
      db.prepare("UPDATE notifications SET status = 'aguardando_envio' WHERE id = ?").run(notificationId);
      return;
    }
    throw error;
  }
}

async function retryPending(db, integrations, config) {
  const pendingStamps = db.prepare("SELECT * FROM timestamps WHERE status = 'aguardando'").all();
  for (const stamp of pendingStamps) {
    await stampSubject(db, integrations, {
      tenantId: stamp.tenant_id,
      subjectType: stamp.subject_type,
      subjectId: stamp.subject_id,
      sha256: stamp.sha256,
    });
  }
  const pendingContracts = db.prepare("SELECT * FROM contracts WHERE status = 'aguardando_assinatura' AND envelope_id IS NULL").all();
  for (const contract of pendingContracts) {
    try {
      const signers = db.prepare("SELECT * FROM contract_signers WHERE contract_id = ?").all(contract.id);
      const envelope = await integrations.signature.createEnvelope({
        contractId: contract.id,
        externalRef: contract.id,
        signers,
      });
      db.prepare("UPDATE contracts SET envelope_id = ?, external_ref = ? WHERE id = ? AND envelope_id IS NULL").run(
        envelope.envelopeId,
        contract.id,
        contract.id,
      );
    } catch (error) {
      if (error.code !== "PROVIDER_DOWN") throw error;
    }
  }
  const pendingSends = db.prepare("SELECT id FROM notifications WHERE status = 'aguardando_envio'").all();
  for (const row of pendingSends) await sendNotification(db, integrations, row.id);
}

function parseJson(value) {
  try {
    return value ? JSON.parse(value) || {} : {};
  } catch {
    return {};
  }
}

function statusLabel(status) {
  return (
    {
      rascunho: "rascunho",
      aguardando_assinatura: "aguardando assinatura",
      assinado: "assinado na simulação",
      aguardando_aprovacao: "aguardando aprovação",
      aprovada: "aprovada",
      aguardando_envio: "aguardando envio",
      enviada: "enviada na simulação",
    }[status] || status
  );
}

function eventLabel(type) {
  return (
    {
      arquivo_registrado: "Arquivo registrado",
      item_adicionado_cofre: "Item adicionado ao cofre",
      tratativa_iniciada: "Início de tratativa",
      contrato_criado: "Contrato ligado à obra",
      contrato_assinado: "Contrato com assinatura simulada concluída",
      contrato_assinado_fora: "Contrato assinado fora recebido",
      notificacao_preparada: "Notificação preparada",
      notificacao_enviada: "Notificação enviada na simulação",
    }[type] || type
  );
}

function vaultItems(db, workId) {
  return db.prepare("SELECT * FROM work_versions WHERE work_id = ? ORDER BY registered_at ASC, rowid ASC").all(workId);
}

function recordAccess(db, user, workId, action, detail = null) {
  db.prepare(
    `INSERT INTO work_access_log (id, tenant_id, work_id, user_id, action, detail, accessed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run(id("acc_"), user.tenant_id, workId, user.id, action, detail || null, nowIso());
}

function listAccess(db, workId) {
  return db
    .prepare(
      `SELECT a.*, u.name FROM work_access_log a JOIN users u ON u.id = a.user_id
       WHERE a.work_id = ? ORDER BY a.accessed_at DESC, a.rowid DESC`,
    )
    .all(workId);
}

function userNames(db) {
  return new Map(db.prepare("SELECT id, name FROM users").all().map((u) => [u.id, u.name]));
}

function storedFileHtml(version, uploadedHash) {
  try {
    const storedHash = sha256Hex(fs.readFileSync(version.storage_path));
    const same = storedHash === version.sha256_server;
    return `<p>Arquivo guardado no cofre: ${
      same
        ? '<span class="ok">confere com o hash registrado</span>'
        : '<span class="bad">diferente do hash registrado</span>'
    }</p>`;
  } catch {
    return `<p class="bad">O arquivo guardado no cofre não foi encontrado.</p>`;
  }
}

function formatWhen(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return (
    new Intl.DateTimeFormat("pt-BR", {
      timeZone: "America/Sao_Paulo",
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(date) + " (horário de Brasília)"
  );
}

function formatBytes(size) {
  const n = Number(size) || 0;
  if (n < 1024) return `${n} bytes`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1).replace(".", ",")} KB`;
  return `${(n / (1024 * 1024)).toFixed(1).replace(".", ",")} MB`;
}

function signatureChoiceHtml(db, tenantId) {
  const enabled = enabledIntegrations(db, tenantId);
  if (!enabled.length) {
    return `<p class="bad">Nenhuma plataforma de assinatura está habilitada.</p><p><a href="/integracoes">Habilitar em Integrações</a></p>`;
  }
  const preferred = enabled.find((p) => p.key === "advsign") || enabled[0];
  const group = (title, list) =>
    list.length
      ? `<p class="choice-title">${title}</p>${list
          .map(
            (p) => `<label class="option"><input type="radio" name="signature_provider" value="${esc(p.key)}" ${p.key === preferred.key ? "checked" : ""}>
              <span><strong>${esc(p.name)}</strong><small>${esc(p.use)}</small></span></label>`,
          )
          .join("")}`
      : "";
  return `<fieldset class="choice">
    <legend>Plataforma de assinatura</legend>
    <p class="note">Escolha conforme o fluxo. Nesta versão a assinatura continua simulada.</p>
    ${group("Sem certificado ICP-Brasil", enabled.filter((p) => !p.icp && !p.external))}
    ${group("Com certificado ICP-Brasil", enabled.filter((p) => p.icp))}
    ${group("Outras plataformas", enabled.filter((p) => p.external))}
    <p class="note"><a href="/integracoes">Habilitar ou integrar outras plataformas</a></p>
  </fieldset>`;
}

function integrationCard(p) {
  const status = p.enabled
    ? p.connected
      ? '<span class="pill ok-pill">habilitada · integrada na simulação</span>'
      : '<span class="pill ok-pill">habilitada</span>'
    : '<span class="pill">desabilitada</span>';
  return `<section class="card integration">
    <p class="eyebrow">${p.icp ? "Com certificado ICP-Brasil" : p.external ? "Outra plataforma" : "Sem certificado ICP-Brasil"}</p>
    <h2>${esc(p.name)}</h2>
    <p>${status}</p>
    <p class="note">${esc(p.use)}</p>
    ${
      p.custom
        ? `<form method="post" action="/integracoes/${esc(p.key)}">
            <input type="hidden" name="acao" value="nome">
            <label>Nome da outra plataforma</label>
            <input name="nome" maxlength="60" value="${esc(p.customName)}" placeholder="Ex.: nome da plataforma">
            <button type="submit" class="secondary">Guardar nome</button>
          </form>`
        : ""
    }
    <div class="actions">
      ${
        p.enabled
          ? `<form method="post" action="/integracoes/${esc(p.key)}"><input type="hidden" name="acao" value="desabilitar"><button type="submit" class="secondary">Desabilitar</button></form>`
          : `<form method="post" action="/integracoes/${esc(p.key)}"><input type="hidden" name="acao" value="habilitar"><button type="submit">Habilitar</button></form>`
      }
      ${
        p.connected
          ? ""
          : `<form method="post" action="/integracoes/${esc(p.key)}"><input type="hidden" name="acao" value="integrar"><button type="submit" class="secondary">Integrar (simulado)</button></form>`
      }
    </div>
  </section>`;
}

function uploadCheckLabel(value) {
  return value === "tipo_tamanho_conteudo" ? "tipo, tamanho e conteúdo conferidos" : String(value || "");
}

function hashHtml(label, hash) {
  return `<div class="hash-box"><span class="hash-label">${esc(label)}</span><code class="mono">${esc(hash)}</code><button type="button" class="copy-button" data-copy="${esc(hash)}" aria-label="Copiar ${esc(label)}">Copiar</button></div>`;
}
