import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";
import { createBackup, restoreBackup, verifyBackup } from "../src/backup.js";
import { openDb } from "../src/db.js";

const MARINA = "marina.exemplo@demonstracao.pi.local";

async function loginDemo(ctx) {
  const jar = cookieJar();
  await login(ctx.base, jar, MARINA, "Demo-Marina-2026", demoSecret(ctx.app, MARINA));
  return jar;
}

const post = (fields) => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(fields),
});

function eventStamp(db, workId, type) {
  const event = db.prepare("SELECT * FROM timeline_events WHERE work_id = ? AND type = ? ORDER BY seq DESC LIMIT 1").get(workId, type);
  assert.ok(event, `evento ${type} existe`);
  const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'timeline_event' AND subject_id = ?").get(event.id);
  return { event, stamp };
}

test("contrato criado, notificação preparada e notificação enviada recebem o carimbo do próprio evento", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra fictícia das lacunas", category: "Texto" }, textFile("obra.txt", "Obra ficticia para carimbo.")),
  });
  assert.equal(created.status, 302);
  const workUrl = created.headers.get("location");
  const workId = workUrl.split("/").pop();

  const contract = await request(ctx.base, jar, `${workUrl}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato fictício", signer_name: "Parte Ficticia", signer_email: "parte.ficticia@exemplo.pi.local" },
      pdfFile("contrato.pdf"),
    ),
  });
  assert.equal(contract.status, 302);
  const contractUrl = contract.headers.get("location");

  const notice = await request(ctx.base, jar, `${contractUrl}/notificacoes`, post({
    subject: "Aviso fictício",
    body: "Texto ficticio.",
    recipient_name: "Parte Ficticia",
    recipient_email: "parte.ficticia@exemplo.pi.local",
    channel_email: "1",
  }));
  assert.equal(notice.status, 302);
  const noticeUrl = notice.headers.get("location");
  const approved = await request(ctx.base, jar, `${noticeUrl}/aprovar`, { method: "POST" });
  assert.equal(approved.status, 302);

  const db = ctx.app.locals.db;
  assert.equal(db.prepare("SELECT status FROM notifications WHERE id = ?").get(noticeUrl.split("/").pop()).status, "enviada");
  for (const type of ["contrato_criado", "notificacao_preparada", "notificacao_enviada"]) {
    const { event, stamp } = eventStamp(db, workId, type);
    assert.ok(stamp, `${type} tem carimbo`);
    assert.equal(stamp.status, "stamped", `${type} carimbado`);
    assert.equal(stamp.sha256, event.event_hash, `${type} carimba o hash do próprio evento`);
    assert.ok(stamp.token_b64);
  }
  const unstamped = db
    .prepare(
      `SELECT e.type FROM timeline_events e
       LEFT JOIN timestamps t ON t.subject_type = 'timeline_event' AND t.subject_id = e.id
       WHERE e.work_id = ? AND t.id IS NULL`,
    )
    .all(workId);
  assert.deepEqual(unstamped, []);

  const timeline = await (await request(ctx.base, jar, `${workUrl}/linha-do-tempo`)).text();
  assert.match(timeline, /Contrato ligado à obra/);
  assert.match(timeline, /Notificação preparada/);
  assert.match(timeline, /Notificação enviada na simulação/);
  assert.match(timeline, /Carimbo ICP-Brasil/);
  assert.doesNotMatch(timeline, /ainda não pedido/);
  assert.doesNotMatch(timeline, /SafeWeb|Autoridade|\bACT\b|Timestamp Authority/i);
});

async function prepareBackup() {
  const ctx = await startTestApp("uso");
  const jar = cookieJar();
  const signup = await request(ctx.base, jar, "/cadastro", post({
    name: "Cliente Ficticio",
    email: "copia.ficticia@exemplo.pi.local",
    password: "Cliente-Ficticio-2026",
    terms: "1",
    disclaimer: "1",
  }));
  assert.equal(signup.status, 302);
  const html = await (await request(ctx.base, jar, "/segundo-fator")).text();
  const secret = html.match(/Segredo para o aplicativo autenticador: <span class="mono">([^<]+)<\/span>/)[1];
  const { totpCode } = await import("../src/totp.js");
  await request(ctx.base, jar, "/segundo-fator/ativar", post({ code: totpCode(secret) }));
  const workFile = textFile("obra.txt", "Arquivo ficticio guardado no cofre da copia.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra da copia conferida", category: "Texto" }, workFile),
  });
  assert.equal(created.status, 302);
  const backupPath = await createBackup(ctx.app.locals.db, ctx.app.locals.config, "lacunas");
  return { ctx, backupPath, workFile };
}

test("manifesto da cópia de segurança guarda o SHA-256 de cada arquivo e a cópia íntegra restaura", async (t) => {
  const { ctx, backupPath, workFile } = await prepareBackup();
  t.after(() => fs.rmSync(ctx.dataDir, { recursive: true, force: true }));
  const manifest = JSON.parse(fs.readFileSync(path.join(backupPath, "manifest.json"), "utf8"));
  assert.ok(manifest.files.includes("pi.sqlite"));
  assert.ok(manifest.files.some((f) => f.startsWith("uploads/")));
  for (const rel of manifest.files) {
    assert.match(manifest.sha256[rel], /^[a-f0-9]{64}$/, `SHA-256 de ${rel}`);
  }
  assert.equal(manifest.sha256["manifest.json"], undefined);
  assert.equal(verifyBackup(backupPath).ok, true);

  await new Promise((resolve) => ctx.server.close(resolve));
  ctx.app.locals.db.close();
  fs.rmSync(ctx.app.locals.config.dbPath, { force: true });
  fs.rmSync(ctx.app.locals.config.uploadDir, { recursive: true, force: true });
  const result = restoreBackup(ctx.app.locals.config, backupPath);
  assert.equal(result.verified, true);
  const restored = openDb(ctx.app.locals.config);
  const version = restored.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(workFile.hash);
  assert.ok(version);
  assert.equal(fs.readFileSync(version.storage_path, "utf8"), "Arquivo ficticio guardado no cofre da copia.");
  restored.close();
});

test("restauração recusa cópia com arquivo alterado ou faltando e não sobrescreve os dados atuais", async (t) => {
  const { ctx, backupPath } = await prepareBackup();
  t.after(() => fs.rmSync(ctx.dataDir, { recursive: true, force: true }));
  const config = ctx.app.locals.config;

  // Estado atual diferente do da cópia, para provar que nada é sobrescrito.
  const marker = path.join(config.uploadDir, "marcador-atual.txt");
  fs.writeFileSync(marker, "dado atual que deve continuar");
  ctx.app.locals.db.prepare("INSERT INTO tenants (id, name, created_at) VALUES ('ten_depois', 'Depois da copia', '2026-12-28')").run();
  const dbBefore = fs.readFileSync(config.dbPath);

  const intact = path.join(ctx.dataDir, "copia-intacta");
  fs.cpSync(backupPath, intact, { recursive: true });

  // 1. Arquivo do cofre alterado.
  const altered = path.join(ctx.dataDir, "copia-alterada");
  fs.cpSync(intact, altered, { recursive: true });
  const manifest = JSON.parse(fs.readFileSync(path.join(altered, "manifest.json"), "utf8"));
  const uploadRel = manifest.files.find((f) => f.startsWith("uploads/"));
  fs.appendFileSync(path.join(altered, uploadRel), " alterado");
  const checkAltered = verifyBackup(altered);
  assert.equal(checkAltered.ok, false);
  assert.match(checkAltered.problems.join(" "), /alterado/);
  assert.throws(() => restoreBackup(config, altered), (error) => error.code === "BACKUP_INVALID");

  // 2. Banco alterado.
  const alteredDb = path.join(ctx.dataDir, "copia-banco-alterado");
  fs.cpSync(intact, alteredDb, { recursive: true });
  fs.appendFileSync(path.join(alteredDb, "pi.sqlite"), Buffer.from([0]));
  assert.throws(() => restoreBackup(config, alteredDb), (error) => error.code === "BACKUP_INVALID");

  // 3. Arquivo faltando.
  const missing = path.join(ctx.dataDir, "copia-faltando");
  fs.cpSync(intact, missing, { recursive: true });
  fs.rmSync(path.join(missing, uploadRel));
  const checkMissing = verifyBackup(missing);
  assert.equal(checkMissing.ok, false);
  assert.match(checkMissing.problems.join(" "), /faltando/);
  assert.throws(() => restoreBackup(config, missing), (error) => error.code === "BACKUP_INVALID");

  // 4. Manifesto antigo, sem SHA-256.
  const old = path.join(ctx.dataDir, "copia-sem-hash");
  fs.cpSync(intact, old, { recursive: true });
  const oldManifest = JSON.parse(fs.readFileSync(path.join(old, "manifest.json"), "utf8"));
  delete oldManifest.sha256;
  fs.writeFileSync(path.join(old, "manifest.json"), JSON.stringify(oldManifest));
  assert.throws(() => restoreBackup(config, old), (error) => error.code === "BACKUP_INVALID");

  // Os dados atuais continuam como estavam.
  assert.equal(fs.readFileSync(marker, "utf8"), "dado atual que deve continuar");
  assert.deepEqual(fs.readFileSync(config.dbPath), dbBefore);
  const row = ctx.app.locals.db.prepare("SELECT name FROM tenants WHERE id = 'ten_depois'").get();
  assert.equal(row.name, "Depois da copia");

  // A cópia íntegra continua aceita.
  assert.equal(verifyBackup(intact).ok, true);
  await new Promise((resolve) => ctx.server.close(resolve));
  ctx.app.locals.db.close();
});
