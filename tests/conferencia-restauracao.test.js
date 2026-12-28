import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";
import { totpCode } from "../src/totp.js";
import { createBackup, restoreBackup, verifyBackup } from "../src/backup.js";
import { openDb } from "../src/db.js";

const MARINA = "marina.exemplo@demonstracao.pi.local";
const post = (fields) => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(fields),
});

async function loginDemo(ctx) {
  const jar = cookieJar();
  await login(ctx.base, jar, MARINA, "Demo-Marina-2026", demoSecret(ctx.app, MARINA));
  return jar;
}

async function createClient(base, jar, email) {
  const signup = await request(base, jar, "/cadastro", post({
    name: "Cliente Ficticio",
    email,
    password: "Cliente-Ficticio-2026",
    terms: "1",
    disclaimer: "1",
  }));
  assert.equal(signup.status, 302);
  const html = await (await request(base, jar, "/segundo-fator")).text();
  const secret = html.match(/Segredo para o aplicativo autenticador: <span class="mono">([^<]+)<\/span>/)[1];
  const activated = await request(base, jar, "/segundo-fator/ativar", post({ code: totpCode(secret) }));
  assert.equal(activated.status, 302);
}

function previousStateDirs(dataDir) {
  const parent = path.dirname(dataDir);
  const prefix = path.basename(dataDir) + "-antes-da-restauracao-";
  return fs.readdirSync(parent).filter((name) => name.startsWith(prefix)).map((name) => path.join(parent, name)).sort();
}

function cleanupPrevious(dataDir) {
  for (const dir of previousStateDirs(dataDir)) fs.rmSync(dir, { recursive: true, force: true });
}

async function prepareUso(email) {
  const ctx = await startTestApp("uso");
  const jar = cookieJar();
  await createClient(ctx.base, jar, email);
  const workFile = textFile("obra.txt", "Arquivo ficticio guardado no cofre da copia.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra da copia conferida", category: "Texto" }, workFile),
  });
  assert.equal(created.status, 302);
  return { ctx, jar, workFile, workId: created.headers.get("location").split("/").pop() };
}

async function stopApp(ctx) {
  await new Promise((resolve) => ctx.server.close(resolve));
  ctx.app.locals.db.close();
}

test("conferência: arquivo guardado no cofre alterado no disco faz o título dizer não confere", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "cofre.alterado.conferencia@exemplo.pi.local");
  const original = textFile("obra.txt", "Texto ficticio da obra guardada no cofre.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra com cofre", category: "Texto" }, original),
  });
  assert.equal(created.status, 302);
  const work = created.headers.get("location");
  const workId = work.split("/").pop();
  const db = ctx.app.locals.db;
  const version = db.prepare("SELECT * FROM work_versions WHERE work_id = ?").get(workId);
  assert.equal(version.file_kept, 1);
  assert.ok(version.storage_path && fs.existsSync(version.storage_path));
  const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'work_version' AND subject_id = ?").get(version.id);
  assert.equal(stamp.status, "stamped");

  // Guardado confere: o título continua "confere".
  const before = await request(ctx.base, jar, work + "/conferir", { method: "POST", body: formWithFile({}, original) });
  const beforeHtml = await before.text();
  assert.match(beforeHtml, /<h1><span class="ok">confere<\/span><\/h1>/);
  assert.match(beforeHtml, /Arquivo guardado no cofre: <span class="ok">confere com o hash registrado<\/span>/);
  assert.match(beforeHtml, /Token do carimbo: válido para este hash e esta cadeia/);

  // Arquivo guardado alterado no disco; o enviado continua igual ao hash registrado e o carimbo válido.
  const savedCopy = fs.readFileSync(version.storage_path);
  fs.writeFileSync(version.storage_path, "Texto ficticio alterado direto no cofre.");
  const after = await request(ctx.base, jar, work + "/conferir", { method: "POST", body: formWithFile({}, original) });
  const afterHtml = await after.text();
  assert.match(afterHtml, /<h1><span class="bad">não confere<\/span><\/h1>/);
  assert.doesNotMatch(afterHtml, /<span class="ok">confere<\/span>/);
  assert.match(afterHtml, /Arquivo guardado no cofre: <span class="bad">diferente do hash registrado<\/span>/);
  assert.match(afterHtml, /Token do carimbo: válido para este hash e esta cadeia/);
  assert.ok(afterHtml.includes("Hash do arquivo enviado: <span class=\"mono\">" + original.hash + "</span>"));

  // Arquivo guardado sumiu do disco: também não pode dizer "confere".
  fs.rmSync(version.storage_path);
  const goneHtml = await (await request(ctx.base, jar, work + "/conferir", { method: "POST", body: formWithFile({}, original) })).text();
  assert.match(goneHtml, /<h1><span class="bad">não confere<\/span><\/h1>/);
  assert.match(goneHtml, /O arquivo guardado no cofre não foi encontrado\./);

  // Guardado de volta: volta a "confere".
  fs.writeFileSync(version.storage_path, savedCopy);
  const againHtml = await (await request(ctx.base, jar, work + "/conferir", { method: "POST", body: formWithFile({}, original) })).text();
  assert.match(againHtml, /<h1><span class="ok">confere<\/span><\/h1>/);
});

test("restauração guarda o estado anterior ao lado da pasta de dados", async (t) => {
  const { ctx, workFile } = await prepareUso("estado.anterior@exemplo.pi.local");
  const config = ctx.app.locals.config;
  t.after(() => {
    cleanupPrevious(ctx.dataDir);
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  });
  const backupPath = await createBackup(ctx.app.locals.db, config, "estado");

  // Estado atual diferente do da cópia.
  const marker = path.join(config.uploadDir, "marcador-depois-da-copia.txt");
  fs.writeFileSync(marker, "marcador do estado anterior");
  ctx.app.locals.db.prepare("INSERT INTO tenants (id, name, created_at) VALUES ('ten_anterior', 'Estado anterior', '2026-12-28')").run();
  fs.mkdirSync(config.outboxDir, { recursive: true });
  fs.writeFileSync(path.join(config.outboxDir, "password-resets.jsonl"), '{"requestId":"ficticio-anterior"}\n');
  await stopApp(ctx);

  const result = restoreBackup(config, backupPath);
  assert.equal(result.verified, true);
  assert.ok(result.previousStateDir, "a restauração informa onde ficou o estado anterior");
  assert.equal(path.dirname(result.previousStateDir), path.dirname(path.resolve(ctx.dataDir)), "fica ao lado da pasta de dados");
  assert.ok(fs.existsSync(result.previousStateDir));

  // O estado anterior guardado tem o marcador, o registro novo e a caixa de saída de antes.
  assert.equal(fs.readFileSync(path.join(result.previousStateDir, "uploads", "marcador-depois-da-copia.txt"), "utf8"), "marcador do estado anterior");
  assert.equal(fs.readFileSync(path.join(result.previousStateDir, "outbox", "password-resets.jsonl"), "utf8"), '{"requestId":"ficticio-anterior"}\n');
  assert.ok(fs.existsSync(path.join(result.previousStateDir, "pki")));
  assert.ok(fs.existsSync(path.join(result.previousStateDir, "secrets")));
  const previous = openDb({ ...config, dbPath: path.join(result.previousStateDir, "pi.sqlite") });
  assert.equal(previous.prepare("SELECT name FROM tenants WHERE id = 'ten_anterior'").get().name, "Estado anterior");
  previous.close();

  // Os dados atuais são os da cópia.
  assert.equal(fs.existsSync(marker), false);
  const restored = openDb(config);
  assert.equal(restored.prepare("SELECT id FROM tenants WHERE id = 'ten_anterior'").get(), undefined);
  const version = restored.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(workFile.hash);
  assert.equal(fs.readFileSync(version.storage_path, "utf8"), "Arquivo ficticio guardado no cofre da copia.");
  restored.close();
});

test("outbox entra na cópia, no manifesto e nos hashes, e volta na restauração", async (t) => {
  const { ctx } = await prepareUso("outbox.copia@exemplo.pi.local");
  const config = ctx.app.locals.config;
  t.after(() => {
    cleanupPrevious(ctx.dataDir);
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  });
  fs.mkdirSync(config.outboxDir, { recursive: true });
  const outboxFile = path.join(config.outboxDir, "password-resets.jsonl");
  fs.writeFileSync(outboxFile, '{"requestId":"ficticio-da-copia"}\n');
  const backupPath = await createBackup(ctx.app.locals.db, config, "outbox");
  const manifest = JSON.parse(fs.readFileSync(path.join(backupPath, "manifest.json"), "utf8"));
  assert.ok(manifest.files.includes("outbox/password-resets.jsonl"));
  assert.match(manifest.sha256["outbox/password-resets.jsonl"], /^[a-f0-9]{64}$/);
  assert.equal(verifyBackup(backupPath).ok, true);

  // outbox adulterado na cópia é recusado pela conferência.
  const tampered = path.join(ctx.dataDir, "copia-outbox-alterada");
  fs.cpSync(backupPath, tampered, { recursive: true });
  fs.appendFileSync(path.join(tampered, "outbox", "password-resets.jsonl"), '{"requestId":"intruso"}\n');
  assert.equal(verifyBackup(tampered).ok, false);

  // Depois da cópia, a caixa de saída atual muda.
  fs.writeFileSync(outboxFile, '{"requestId":"ficticio-depois"}\n');
  await stopApp(ctx);
  assert.throws(() => restoreBackup(config, tampered), (error) => error.code === "BACKUP_INVALID");
  assert.equal(fs.readFileSync(outboxFile, "utf8"), '{"requestId":"ficticio-depois"}\n');

  restoreBackup(config, backupPath);
  assert.equal(fs.readFileSync(outboxFile, "utf8"), '{"requestId":"ficticio-da-copia"}\n');
});

test("cópia antiga sem outbox continua restaurando", async (t) => {
  const { ctx, workFile } = await prepareUso("copia.antiga@exemplo.pi.local");
  const config = ctx.app.locals.config;
  t.after(() => {
    cleanupPrevious(ctx.dataDir);
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  });
  fs.mkdirSync(config.outboxDir, { recursive: true });
  fs.writeFileSync(path.join(config.outboxDir, "password-resets.jsonl"), '{"requestId":"ficticio"}\n');
  const backupPath = await createBackup(ctx.app.locals.db, config, "antiga");

  // Simula uma cópia feita antes de outbox entrar na cópia.
  const old = path.join(ctx.dataDir, "copia-antiga");
  fs.cpSync(backupPath, old, { recursive: true });
  fs.rmSync(path.join(old, "outbox"), { recursive: true, force: true });
  const manifest = JSON.parse(fs.readFileSync(path.join(old, "manifest.json"), "utf8"));
  manifest.files = manifest.files.filter((f) => !f.startsWith("outbox/"));
  for (const key of Object.keys(manifest.sha256)) if (key.startsWith("outbox/")) delete manifest.sha256[key];
  fs.writeFileSync(path.join(old, "manifest.json"), JSON.stringify(manifest, null, 2));
  assert.equal(verifyBackup(old).ok, true);

  fs.writeFileSync(path.join(config.outboxDir, "password-resets.jsonl"), '{"requestId":"ficticio-atual"}\n');
  fs.rmSync(config.uploadDir, { recursive: true, force: true });
  await stopApp(ctx);
  const result = restoreBackup(config, old);
  assert.equal(result.verified, true);
  const restored = openDb(config);
  const version = restored.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(workFile.hash);
  assert.equal(fs.readFileSync(version.storage_path, "utf8"), "Arquivo ficticio guardado no cofre da copia.");
  restored.close();
  // Sem outbox na cópia, a caixa de saída atual fica como estava.
  assert.equal(fs.readFileSync(path.join(config.outboxDir, "password-resets.jsonl"), "utf8"), '{"requestId":"ficticio-atual"}\n');
});

test("cópia adulterada continua recusada e os dados atuais, inclusive outbox, continuam iguais", async (t) => {
  const { ctx } = await prepareUso("copia.adulterada@exemplo.pi.local");
  const config = ctx.app.locals.config;
  t.after(() => {
    cleanupPrevious(ctx.dataDir);
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  });
  fs.mkdirSync(config.outboxDir, { recursive: true });
  fs.writeFileSync(path.join(config.outboxDir, "password-resets.jsonl"), '{"requestId":"ficticio"}\n');
  const backupPath = await createBackup(ctx.app.locals.db, config, "adulterada");
  const marker = path.join(config.uploadDir, "marcador-atual.txt");
  fs.writeFileSync(marker, "dado atual que deve continuar");
  fs.writeFileSync(path.join(config.outboxDir, "password-resets.jsonl"), '{"requestId":"ficticio-atual"}\n');
  ctx.app.locals.db.pragma("wal_checkpoint(TRUNCATE)");
  const dbBefore = fs.readFileSync(config.dbPath);
  const outboxBefore = fs.readFileSync(path.join(config.outboxDir, "password-resets.jsonl"));

  const altered = path.join(ctx.dataDir, "copia-adulterada");
  fs.cpSync(backupPath, altered, { recursive: true });
  fs.appendFileSync(path.join(altered, "pi.sqlite"), Buffer.from([0]));
  assert.throws(() => restoreBackup(config, altered), (error) => error.code === "BACKUP_INVALID");

  assert.deepEqual(fs.readFileSync(config.dbPath), dbBefore);
  assert.equal(fs.readFileSync(marker, "utf8"), "dado atual que deve continuar");
  assert.deepEqual(fs.readFileSync(path.join(config.outboxDir, "password-resets.jsonl")), outboxBefore);
  // Recusa antes de mexer: nenhum estado anterior é criado.
  assert.deepEqual(previousStateDirs(ctx.dataDir), []);
  await stopApp(ctx);
});

test("página da prova não diz que o link está acima; as outras telas mantêm a frase", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra fictícia da prova", category: "Design" }, textFile("obra.txt", "Obra ficticia.")),
  });
  const workUrl = created.headers.get("location");
  const contract = await request(ctx.base, jar, workUrl + "/contratos", {
    method: "POST",
    body: formWithFile({ title: "Contrato fictício", signer_name: "Parte Ficticia", signer_email: "parte@demonstracao.pi.local" }, pdfFile("c.pdf")),
  });
  const contractUrl = contract.headers.get("location");
  await request(ctx.base, jar, contractUrl + "/assinar", { method: "POST" });
  await request(ctx.base, jar, contractUrl + "/concluir-assinatura", { method: "POST" });
  const notice = await request(ctx.base, jar, contractUrl + "/notificacoes", post({
    subject: "Aviso fictício", body: "Texto fictício.", recipient_name: "Rita Ficticia", recipient_email: "rita@demonstracao.pi.local",
    channel_email: "1",
  }));
  const noticeUrl = notice.headers.get("location");
  await request(ctx.base, jar, noticeUrl + "/aprovar", { method: "POST" });
  const detail = await (await request(ctx.base, jar, noticeUrl)).text();
  const code = detail.match(/href="(\/n\/[^"\/]+)"/)[1];

  const proof = await (await fetch(ctx.base + code + "/prova")).text();
  assert.doesNotMatch(proof, /link interno simulado acima/);
  assert.match(proof, /Não é o formato real da AR Online/);
  assert.match(proof, /Esta página é o link interno simulado da prova\./);

  for (const [where, html] of [
    ["notificação", detail],
    ["pública", await (await fetch(ctx.base + code)).text()],
    ["relatório", await (await fetch(ctx.base + code + "/relatorio")).text()],
  ]) {
    assert.match(html, /O link que abre a prova é o link interno simulado acima\./, where);
  }
});
