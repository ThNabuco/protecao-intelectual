import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { startTestApp, cookieJar, request, textFile, pdfFile, formWithFile } from "./helpers.js";
import { totpCode } from "../src/totp.js";
import { readOutbox, issueResetTokenForDelivery, sanitizeOutbox } from "../src/recovery.js";
import { randomToken } from "../src/crypto.js";
import { sha256Text } from "../src/ids.js";
import { createBackup, restoreBackup } from "../src/backup.js";
import { openDb } from "../src/db.js";
import { verifyStamp } from "../src/pki.js";
import { loadConfig } from "../src/config.js";
import { FORBIDDEN_UI } from "../src/copy.js";

async function createClient(base, jar, email) {
  const signup = await request(base, jar, "/cadastro", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      name: "Cliente Ficticio",
      email,
      password: "Cliente-Ficticio-2026",
      terms: "1",
      disclaimer: "1",
    }),
  });
  assert.equal(signup.status, 302);
  const activatePage = await request(base, jar, "/segundo-fator");
  const html = await activatePage.text();
  assert.doesNotMatch(html, /Código atual da demonstração/);
  const secret = html.match(/Segredo para o aplicativo autenticador: <span class="mono">([^<]+)<\/span>/)[1];
  const activated = await request(base, jar, "/segundo-fator/ativar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: totpCode(secret) }),
  });
  assert.equal(activated.status, 302);
  return secret;
}

test("modo de uso não mostra senhas nem contas fictícias", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const home = await (await fetch(ctx.base + "/")).text();
  const login = await (await fetch(ctx.base + "/entrar")).text();
  assert.doesNotMatch(home, /Demo-Marina-2026|marina.exemplo@demonstracao/);
  assert.doesNotMatch(login, /Código atual do segundo fator|Senha:/);
  assert.match(home, /Crie a sua conta/);
  const users = ctx.app.locals.db.prepare("SELECT COUNT(*) AS n FROM users").get().n;
  assert.equal(users, 0);
});

test("cliente novo usa o fluxo sem atalho de demonstração", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  const email = "cliente.novo@exemplo.pi.local";
  await createClient(ctx.base, jar, email);

  const painel = await request(ctx.base, jar, "/painel");
  assert.equal(painel.status, 200);
  assert.match(await painel.text(), /Cliente Ficticio/);

  const workFile = textFile("obra.txt", "Obra ficticia do cliente novo.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra do cliente", category: "Texto" }, workFile),
  });
  const workUrl = created.headers.get("location");
  const workHtml = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(workHtml, new RegExp(workFile.hash));
  assert.match(workHtml, /Carimbo ICP-Brasil/); // texto do carimbo mudou por decisão de 28/12/2026

  const workId = workUrl.split("/").pop();
  const checkOk = await request(ctx.base, jar, `/obras/${workId}/conferir`, {
    method: "POST",
    body: formWithFile({}, workFile),
  });
  assert.match(await checkOk.text(), /confere/);

  await request(ctx.base, jar, `/obras/${workId}/tratativa`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ content: "Conversa ficticia", fact: "Combinado ficticio" }),
  });
  const timeline = await (await request(ctx.base, jar, `/obras/${workId}/linha-do-tempo`)).text();
  assert.match(timeline, /Arquivo registrado/);
  assert.match(timeline, /Início de tratativa/);

  const contract = await request(ctx.base, jar, `/obras/${workId}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato do cliente", signer_name: "Parte Ficticia", signer_email: "parte.ficticia@exemplo.pi.local" },
      pdfFile("contrato.pdf"),
    ),
  });
  const contractUrl = contract.headers.get("location");
  await request(ctx.base, jar, `${contractUrl}/assinar`, { method: "POST" });
  await request(ctx.base, jar, `${contractUrl}/concluir-assinatura`, { method: "POST" });
  const contractHtml = await (await request(ctx.base, jar, contractUrl)).text();
  assert.match(contractHtml, /assinado na simulação/);
  assert.match(contractHtml, /Plataforma de assinatura:<\/strong> ADV Sign/); // em 28/12/2026 a tela passou a dizer se o fluxo usa certificado ICP-Brasil

  const notice = await request(ctx.base, jar, `${contractUrl}/notificacoes`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      subject: "Aviso do cliente",
      body: "Texto ficticio.",
      recipient_name: "Parte Ficticia",
      recipient_email: "parte.ficticia@exemplo.pi.local",
      channel_email: "1",
    }),
  });
  await request(ctx.base, jar, `${notice.headers.get("location")}/aprovar`, { method: "POST" });
  const noticeHtml = await (await request(ctx.base, jar, notice.headers.get("location"))).text();
  const publicPath = noticeHtml.match(/href="(\/n\/[^"]+)"/)[1];
  const publicHtml = await (await fetch(ctx.base + publicPath)).text();
  assert.match(publicHtml, /Aviso do cliente/);
  assert.doesNotMatch(publicHtml, /parte.ficticia@exemplo.pi.local/);

  await request(ctx.base, jar, "/sair", { method: "POST" });
  const afterLogout = await request(ctx.base, jar, "/painel");
  assert.equal(afterLogout.status, 302);
});

test("recuperação registra o pedido sem gravar token utilizável no disco", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  const email = "recupera.ficticio@exemplo.pi.local";
  await createClient(ctx.base, jar, email);
  await request(ctx.base, jar, "/sair", { method: "POST" });

  const asked = await request(ctx.base, cookieJar(), "/recuperar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email }),
  });
  const askedHtml = await asked.text();
  assert.match(askedHtml, /Pedido registrado/);
  assert.match(askedHtml, /ainda não redefine a senha/);
  assert.match(askedHtml, /envio de e-mail não está ligado/);
  assert.doesNotMatch(askedHtml, /fica pronto para quando houver envio/);
  assert.doesNotMatch(askedHtml, /\/redefinir\//);

  const outbox = readOutbox(ctx.app.locals.config);
  assert.equal(outbox.length > 0, true);
  for (const row of outbox) {
    assert.equal("resetPath" in row, false);
    assert.equal("token" in row, false);
    assert.equal("email" in row, false);
  }
  const disk = JSON.stringify(outbox);
  assert.doesNotMatch(disk, /\/redefinir\//);

  const stored = ctx.app.locals.db.prepare("SELECT token_hash FROM password_resets WHERE user_id IS NOT NULL").all();
  assert.equal(stored.every((row) => row.token_hash == null), true);

  const invented = await fetch(`${ctx.base}/redefinir/${randomToken()}`);
  assert.equal(invented.status, 400);

  const requestId = outbox.at(-1).requestId;
  assert.throws(() => issueResetTokenForDelivery(ctx.app.locals.db, ctx.app.locals.config, requestId));
});

test("caminho de redefinição funciona quando um token é emitido para envio futuro", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  const email = "redefine.ficticio@exemplo.pi.local";
  await createClient(ctx.base, jar, email);
  const user = ctx.app.locals.db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  const token = randomToken();
  ctx.app.locals.db.prepare(
    `INSERT INTO password_resets (id, user_id, token_hash, expires_at, used_at, created_at)
     VALUES (?, ?, ?, ?, NULL, ?)`,
  ).run("rcv_teste", user.id, sha256Text(token), new Date(Date.now() + 60_000).toISOString(), new Date().toISOString());

  const reset = await request(ctx.base, cookieJar(), `/redefinir/${token}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ password: "Nova-Senha-Ficticia-2026" }),
  });
  assert.equal(reset.status, 302);

  const loginJar = cookieJar();
  const login = await request(ctx.base, loginJar, "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email, password: "Nova-Senha-Ficticia-2026" }),
  });
  assert.equal(login.status, 302);
});

test("cópia de segurança restaura banco e arquivos", async (t) => {
  const ctx = await startTestApp("uso");
  const jar = cookieJar();
  const email = "backup.ficticio@exemplo.pi.local";
  await createClient(ctx.base, jar, email);
  const workFile = textFile("obra.txt", "Arquivo ficticio para a copia.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra da copia", category: "Texto" }, workFile),
  });
  const workId = created.headers.get("location").split("/").pop();
  const backupPath = await createBackup(ctx.app.locals.db, ctx.app.locals.config, "teste");
  await new Promise((resolve) => ctx.server.close(resolve));
  ctx.app.locals.db.close();

  fs.rmSync(ctx.app.locals.config.dbPath, { force: true });
  fs.rmSync(ctx.app.locals.config.uploadDir, { recursive: true, force: true });
  restoreBackup(ctx.app.locals.config, backupPath);

  const restored = openDb(ctx.app.locals.config);
  const user = restored.prepare("SELECT email FROM users WHERE email = ?").get(email);
  const work = restored.prepare("SELECT title FROM works WHERE id = ?").get(workId);
  const version = restored.prepare("SELECT * FROM work_versions WHERE work_id = ?").get(workId);
  const stamp = restored.prepare("SELECT * FROM timestamps WHERE subject_type = 'work_version' AND subject_id = ?").get(version.id);
  assert.equal(user.email, email);
  assert.equal(work.title, "Obra da copia");
  assert.equal(fs.readFileSync(version.storage_path, "utf8"), "Arquivo ficticio para a copia.");
  const verified = verifyStamp({
    tokenB64: stamp.token_b64,
    sha256Hex: version.sha256_server,
    chainPem: stamp.chain_pem,
    pkiDir: ctx.app.locals.config.pkiDir,
  });
  assert.equal(verified.ok, true);
  restored.close();
  fs.rmSync(ctx.dataDir, { recursive: true, force: true });
});

test("sem credencial a integração continua simulada", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  assert.equal(ctx.app.locals.config.integrations.timestamp, "simulated");
  assert.equal(ctx.app.locals.config.integrations.signature, "simulated");
  assert.equal(ctx.app.locals.config.integrations.notify, "simulated");
  const home = await (await fetch(ctx.base + "/")).text();
  assert.match(home, /Integrações simuladas/);
  const planos = await (await fetch(ctx.base + "/planos")).text();
  assert.match(planos, /aguardam decisão do Thiago/);
  assert.match(planos, /fictício, a resolver depois|fictícios, a resolver depois/);
  for (const m of planos.matchAll(/R\$/g)) assert.match(planos.slice(m.index, m.index + 40), /fictício/, "preço sem marca de fictício");
});

test("modo real sem permissão de chamada continua simulado", () => {
  const previous = {
    SAFEWEB_MODE: process.env.SAFEWEB_MODE,
    SAFEWEB_API_URL: process.env.SAFEWEB_API_URL,
    SAFEWEB_API_KEY: process.env.SAFEWEB_API_KEY,
    PI_ALLOW_REAL_CALLS: process.env.PI_ALLOW_REAL_CALLS,
  };
  process.env.SAFEWEB_MODE = "real";
  process.env.SAFEWEB_API_URL = "https://exemplo.invalid/safeweb";
  process.env.SAFEWEB_API_KEY = "chave-ficticia-nao-usar";
  delete process.env.PI_ALLOW_REAL_CALLS;
  const config = loadConfig({ env: "uso", dataDir: fs.mkdtempSync(path.join(os.tmpdir(), "pi-cfg-")) });
  assert.equal(config.integrations.timestamp, "simulated");
  for (const [key, value] of Object.entries(previous)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(config.dataDir, { recursive: true, force: true });
});

test("ambientes privados escutam só em 127.0.0.1", () => {
  for (const env of ["demo", "uso", "test"]) {
    const config = loadConfig({ env, dataDir: fs.mkdtempSync(path.join(os.tmpdir(), "pi-host-")) });
    assert.equal(config.listenHost, "127.0.0.1");
    fs.rmSync(config.dataDir, { recursive: true, force: true });
  }
});

test("segundo fator limita tentativas erradas", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "totp.limite@exemplo.pi.local");
  await request(ctx.base, jar, "/sair", { method: "POST" });
  await request(ctx.base, jar, "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: "totp.limite@exemplo.pi.local", password: "Cliente-Ficticio-2026" }),
  });
  let last;
  for (let i = 0; i < 5; i += 1) {
    last = await request(ctx.base, jar, "/segundo-fator", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ code: "000000" }),
    });
    assert.equal(last.status, 401);
  }
  last = await request(ctx.base, jar, "/segundo-fator", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: "000000" }),
  });
  assert.equal(last.status, 429);
  assert.match(await last.text(), /Espere alguns minutos/);
});

test("relatório público usa o mesmo limite da página pública", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const limit = ctx.app.locals.config.publicPageMaxAttempts;
  let last;
  for (let i = 0; i < limit; i += 1) {
    last = await fetch(`${ctx.base}/n/codigo-inexistente/relatorio`);
    assert.equal(last.status, 404);
  }
  last = await fetch(`${ctx.base}/n/codigo-inexistente/relatorio`);
  assert.equal(last.status, 429);
});

test("destinatário pode abrir a página pública e o relatório algumas vezes", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "publico.limite@exemplo.pi.local");
  const workFile = textFile("obra.txt", "Obra ficticia para pagina publica.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra publica", category: "Texto" }, workFile),
  });
  const workId = created.headers.get("location").split("/").pop();
  const contract = await request(ctx.base, jar, `/obras/${workId}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato publico", signer_name: "Parte Ficticia", signer_email: "parte.publico@exemplo.pi.local" },
      pdfFile("contrato.pdf"),
    ),
  });
  const contractUrl = contract.headers.get("location");
  await request(ctx.base, jar, `${contractUrl}/assinar`, { method: "POST" });
  await request(ctx.base, jar, `${contractUrl}/concluir-assinatura`, { method: "POST" });
  const notice = await request(ctx.base, jar, `${contractUrl}/notificacoes`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      subject: "Aviso publico",
      body: "Texto ficticio.",
      recipient_name: "Parte Ficticia",
      recipient_email: "parte.publico@exemplo.pi.local",
      channel_email: "1",
    }),
  });
  await request(ctx.base, jar, `${notice.headers.get("location")}/aprovar`, { method: "POST" });
  const noticeHtml = await (await request(ctx.base, jar, notice.headers.get("location"))).text();
  const publicPath = noticeHtml.match(/href="(\/n\/[^"]+)"/)[1];
  for (let i = 0; i < 10; i += 1) {
    const page = await fetch(ctx.base + publicPath);
    const report = await fetch(`${ctx.base}${publicPath}/relatorio`);
    assert.equal(page.status, 200);
    assert.equal(report.status, 200);
  }
});

test("conferência compara o hash do navegador com o hash do servidor", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "hash.conferir@exemplo.pi.local");
  const workFile = textFile("obra.txt", "Arquivo ficticio para conferir hash.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra hash", category: "Texto" }, workFile),
  });
  const workId = created.headers.get("location").split("/").pop();
  const form = formWithFile({}, workFile);
  form.set("sha256_client", "0".repeat(64));
  const mismatch = await request(ctx.base, jar, `/obras/${workId}/conferir`, {
    method: "POST",
    body: form,
  });
  assert.equal(mismatch.status, 400);
  assert.match(await mismatch.text(), /hash do navegador não confere/);

  const omitted = new FormData();
  omitted.set("file", new Blob([workFile.buffer]), workFile.name);
  const missing = await request(ctx.base, jar, `/obras/${workId}/conferir`, {
    method: "POST",
    body: omitted,
  });
  assert.equal(missing.status, 400);
  assert.match(await missing.text(), /hash do navegador não confere/);
});

test("cliente novo não vira administrador e não vê cópia de segurança", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "sem.admin@exemplo.pi.local");
  const user = ctx.app.locals.db.prepare("SELECT role FROM users WHERE email = ?").get("sem.admin@exemplo.pi.local");
  assert.equal(user.role, "owner");
  const conta = await (await request(ctx.base, jar, "/conta")).text();
  assert.doesNotMatch(conta, /cópia de segurança|\/admin\/copia/i);
  const backup = await request(ctx.base, jar, "/admin/copia", { method: "POST" });
  assert.equal(backup.status, 404);
});

test("telas principais do modo de uso não usam textos proibidos", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  assert.equal(FORBIDDEN_UI.includes("validade jurídica"), true);
  const jar = cookieJar();
  await createClient(ctx.base, jar, "textos.ficticio@exemplo.pi.local");
  const workFile = textFile("obra.txt", "Obra ficticia para textos.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra textos", category: "Texto" }, workFile),
  });
  const workUrl = created.headers.get("location");
  const workId = workUrl.split("/").pop();
  const contract = await request(ctx.base, jar, `/obras/${workId}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato textos", signer_name: "Parte Ficticia", signer_email: "parte.textos@exemplo.pi.local" },
      pdfFile("contrato.pdf"),
    ),
  });
  const contractUrl = contract.headers.get("location");
  await request(ctx.base, jar, `${contractUrl}/assinar`, { method: "POST" });
  await request(ctx.base, jar, `${contractUrl}/concluir-assinatura`, { method: "POST" });
  const notice = await request(ctx.base, jar, `${contractUrl}/notificacoes`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      subject: "Aviso textos",
      body: "Texto ficticio.",
      recipient_name: "Parte Ficticia",
      recipient_email: "parte.textos@exemplo.pi.local",
      channel_email: "1",
    }),
  });
  await request(ctx.base, jar, `${notice.headers.get("location")}/aprovar`, { method: "POST" });
  const noticeHtml = await (await request(ctx.base, jar, notice.headers.get("location"))).text();
  const publicPath = noticeHtml.match(/href="(\/n\/[^"]+)"/)[1];

  const pages = [
    ["/", false],
    ["/entrar", false],
    ["/cadastro", false],
    ["/recuperar", false],
    ["/planos", false],
    ["/painel", true],
    ["/conta", true],
    ["/obras/nova", true],
    [workUrl, true],
    [`${workUrl}/conferir`, true],
    [`${workUrl}/linha-do-tempo`, true],
    [`${workUrl}/contratos/novo`, true],
    [contractUrl, true],
    [notice.headers.get("location"), true],
    [publicPath, false],
    [`${publicPath}/relatorio`, false],
  ];
  const forbidden = [
    "validade jurídica",
    "laudo",
    "inviolável",
    "autoria",
    "titularidade",
    "primeiro registro",
    "garante",
    "stj validou",
    "dossiê",
    "cartório",
    "fé pública",
    "blindada",
  ];
  for (const [pathname, auth] of pages) {
    const response = auth ? await request(ctx.base, jar, pathname) : await fetch(ctx.base + pathname);
    const html = (await response.text()).toLowerCase();
    for (const word of forbidden) assert.equal(html.includes(word), false, `${pathname} contém ${word}`);
    assert.equal(/\bbry\b/.test(html), false, `${pathname} contém BRy`);
    assert.equal(/\blido\b/.test(html), false, `${pathname} contém lido`);
    assert.equal(html.includes("leitura"), false, `${pathname} contém leitura`);
  }
});

test("falhas de uma conta não bloqueiam outra conta no mesmo IP", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const emailA = "conta.a.ip@exemplo.pi.local";
  const emailB = "conta.b.ip@exemplo.pi.local";
  await createClient(ctx.base, cookieJar(), emailA);
  await createClient(ctx.base, cookieJar(), emailB);

  for (let i = 0; i < 5; i += 1) {
    const failed = await request(ctx.base, cookieJar(), "/entrar", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ email: emailA, password: "senha-errada-ficticia" }),
    });
    assert.equal(failed.status, 401);
  }
  const lockedA = await request(ctx.base, cookieJar(), "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: emailA, password: "Cliente-Ficticio-2026" }),
  });
  assert.equal(lockedA.status, 429);
  const loginB = await request(ctx.base, cookieJar(), "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: emailB, password: "Cliente-Ficticio-2026" }),
  });
  assert.equal(loginB.status, 302);
});

test("falhas do segundo fator de uma conta não bloqueiam outra conta no mesmo IP", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const emailA = "totp.a.ip@exemplo.pi.local";
  const emailB = "totp.b.ip@exemplo.pi.local";
  await createClient(ctx.base, cookieJar(), emailA);
  const secretB = await createClient(ctx.base, cookieJar(), emailB);

  const jarA = cookieJar();
  await request(ctx.base, jarA, "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: emailA, password: "Cliente-Ficticio-2026" }),
  });
  for (let i = 0; i < 5; i += 1) {
    const failed = await request(ctx.base, jarA, "/segundo-fator", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ code: "000000" }),
    });
    assert.equal(failed.status, 401);
  }
  const lockedA = await request(ctx.base, jarA, "/segundo-fator", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: "000000" }),
  });
  assert.equal(lockedA.status, 429);

  const jarB = cookieJar();
  await request(ctx.base, jarB, "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: emailB, password: "Cliente-Ficticio-2026" }),
  });
  const okB = await request(ctx.base, jarB, "/segundo-fator", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: totpCode(secretB) }),
  });
  assert.equal(okB.status, 302);

  const jarC = cookieJar();
  const signup = await request(ctx.base, jarC, "/cadastro", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      name: "Cliente Ficticio C",
      email: "totp.c.ip@exemplo.pi.local",
      password: "Cliente-Ficticio-2026",
      terms: "1",
      disclaimer: "1",
    }),
  });
  assert.equal(signup.status, 302);
  const activatePage = await request(ctx.base, jarC, "/segundo-fator");
  const html = await activatePage.text();
  const secretC = html.match(/Segredo para o aplicativo autenticador: <span class="mono">([^<]+)<\/span>/)[1];
  const activated = await request(ctx.base, jarC, "/segundo-fator/ativar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: totpCode(secretC) }),
  });
  assert.equal(activated.status, 302);
});

test("pedidos de recuperação de e-mails diferentes no mesmo IP não se bloqueiam", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  for (let i = 0; i < 5; i += 1) {
    const asked = await request(ctx.base, cookieJar(), "/recuperar", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ email: "recupera.a.ip@exemplo.pi.local" }),
    });
    assert.equal(asked.status, 200);
  }
  const locked = await request(ctx.base, cookieJar(), "/recuperar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: "recupera.a.ip@exemplo.pi.local" }),
  });
  assert.equal(locked.status, 429);
  const other = await request(ctx.base, cookieJar(), "/recuperar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ email: "recupera.b.ip@exemplo.pi.local" }),
  });
  assert.equal(other.status, 200);
  assert.match(await other.text(), /Pedido registrado/);
});

test("reescrita da caixa de recuperação mantém arquivo 600 e pasta 700", async (t) => {
  const ctx = await startTestApp("uso");
  t.after(() => ctx.close());
  const dir = ctx.app.locals.config.outboxDir;
  const file = path.join(dir, "password-resets.jsonl");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify({ requestId: "rcv_antigo", resetPath: "/redefinir/token-ficticio", createdAt: "2026-12-27T00:00:00.000Z" })}\n`);
  fs.chmodSync(dir, 0o755);
  fs.chmodSync(file, 0o644);
  sanitizeOutbox(ctx.app.locals.config);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
  const rewritten = fs.readFileSync(file, "utf8");
  assert.doesNotMatch(rewritten, /redefinir|token-ficticio/);
});
