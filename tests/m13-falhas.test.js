// Testes de falha do M13 (revisão da Tecnologia, 26/12/2026).
// Rodam só nesta cópia, com dados fictícios e pastas temporárias.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { startTestApp, cookieJar, request, textFile, pdfFile, formWithFile } from "./helpers.js";
import { totpCode } from "../src/totp.js";
import { signAdvSignPayload } from "../src/webhook.js";
import { createApp } from "../src/app.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const FORM = { "content-type": "application/x-www-form-urlencoded" };

async function createClient(base, jar, email) {
  const signup = await request(base, jar, "/cadastro", {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      name: "Cliente Ficticio",
      email,
      password: "Cliente-Ficticio-2026",
      terms: "1",
      disclaimer: "1",
    }),
  });
  assert.equal(signup.status, 302);
  const html = await (await request(base, jar, "/segundo-fator")).text();
  const secret = html.match(/Segredo para o aplicativo autenticador: <span class="mono">([^<]+)<\/span>/)[1];
  const activated = await request(base, jar, "/segundo-fator/ativar", {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({ code: totpCode(secret) }),
  });
  assert.equal(activated.status, 302);
}

async function createWork(base, jar, title, file) {
  const created = await request(base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title, category: "Texto" }, file),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

async function createContract(base, jar, workUrl, title) {
  const created = await request(base, jar, `${workUrl}/contratos`, {
    method: "POST",
    body: formWithFile({ title, signer_name: "Parte Ficticia", signer_email: "parte.ficticia@exemplo.pi.local" }, pdfFile("contrato.pdf")),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

async function createNotice(base, jar, contractUrl, subject) {
  const created = await request(base, jar, `${contractUrl}/notificacoes`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({
      subject,
      body: "Texto ficticio da notificacao.",
      recipient_name: "Parte Ficticia",
      recipient_email: "parte.ficticia@exemplo.pi.local",
      channel_email: "1",
    }),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

async function provider(base, name, available) {
  const r = await fetch(base + "/teste/fornecedor", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name, available }),
  });
  assert.equal(r.status, 200);
}

async function reprocess(base) {
  const r = await fetch(base + "/teste/reprocessar", { method: "POST" });
  assert.equal(r.status, 200);
}

const lastId = (url) => url.split("/").pop();

test("M13: cliente A tenta abrir obra, contrato ou notificação do cliente B e recebe não encontrado", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const a = cookieJar();
  const b = cookieJar();
  await createClient(ctx.base, a, "cliente.a.m13@exemplo.pi.local");
  await createClient(ctx.base, b, "cliente.b.m13@exemplo.pi.local");

  const fileB = textFile("obra-b.txt", "Obra ficticia exclusiva do cliente B.");
  const workB = await createWork(ctx.base, b, "Obra secreta do B", fileB);
  const contractB = await createContract(ctx.base, b, workB, "Contrato secreto do B");
  const noticeB = await createNotice(ctx.base, b, contractB, "Aviso secreto do B");

  const reads = [workB, `${workB}/linha-do-tempo`, `${workB}/conferir`, `${workB}/contratos/novo`, contractB, noticeB];
  for (const url of reads) {
    const r = await request(ctx.base, a, url);
    const html = await r.text();
    assert.equal(r.status, 404, `GET ${url} deveria ser 404 para o cliente A`);
    assert.match(html, /Não encontrado/);
    assert.doesNotMatch(html, /secreto do B|exclusiva do cliente B/);
  }

  const writes = [
    [`${workB}/tratativa`, { method: "POST", headers: FORM, body: new URLSearchParams({ content: "x", fact: "y" }) }],
    [`${workB}/conferir`, { method: "POST", body: formWithFile({}, fileB) }],
    [`${workB}/contratos`, { method: "POST", body: formWithFile({ title: "invasao", signer_name: "A", signer_email: "a@exemplo.pi.local" }, pdfFile("x.pdf")) }],
    [`${contractB}/assinar`, { method: "POST" }],
    [`${contractB}/concluir-assinatura`, { method: "POST" }],
    [`${contractB}/notificacoes`, { method: "POST", headers: FORM, body: new URLSearchParams({ subject: "invasao", body: "x", recipient_name: "A", recipient_email: "a@exemplo.pi.local" }) }],
    [`${noticeB}/aprovar`, { method: "POST" }],
    [`${noticeB}/enviar`, { method: "POST" }],
  ];
  for (const [url, options] of writes) {
    const r = await request(ctx.base, a, url, options);
    assert.equal(r.status, 404, `${options.method} ${url} deveria ser 404 para o cliente A`);
  }

  const db = ctx.app.locals.db;
  assert.equal(db.prepare("SELECT status FROM contracts WHERE id = ?").get(lastId(contractB)).status, "rascunho");
  assert.equal(db.prepare("SELECT status FROM notifications WHERE id = ?").get(lastId(noticeB)).status, "aguardando_aprovacao");
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM contracts WHERE work_id = ?").get(lastId(workB)).n, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM notifications WHERE contract_id = ?").get(lastId(contractB)).n, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM treatment_chains WHERE work_id = ?").get(lastId(workB)).n, 0);

  const owner = await request(ctx.base, b, noticeB);
  assert.equal(owner.status, 200);
});

test("M13: notificação não aprovada não sai, mesmo forçando o envio ou a nova tentativa", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "nao.aprovada.m13@exemplo.pi.local");
  const work = await createWork(ctx.base, jar, "Obra aviso", textFile("o.txt", "Obra ficticia para aviso."));
  const contract = await createContract(ctx.base, jar, work, "Contrato aviso");
  const notice = await createNotice(ctx.base, jar, contract, "Aviso ainda nao aprovado");
  const noticeId = lastId(notice);
  const db = ctx.app.locals.db;
  const code = db.prepare("SELECT public_code FROM notifications WHERE id = ?").get(noticeId).public_code;

  for (let i = 0; i < 2; i += 1) {
    const forced = await request(ctx.base, jar, `${notice}/enviar`, { method: "POST" });
    assert.equal(forced.status, 400);
    assert.match(await forced.text(), /ainda não foi aprovada/);
  }
  await reprocess(ctx.base);

  const row = db.prepare("SELECT * FROM notifications WHERE id = ?").get(noticeId);
  assert.equal(row.status, "aguardando_aprovacao");
  assert.equal(row.sent_at, null);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM notification_channels WHERE notification_id = ?").get(noticeId).n, 0);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM notification_reports WHERE notification_id = ?").get(noticeId).n, 0);
  assert.equal(
    db.prepare("SELECT COUNT(*) AS n FROM timeline_events WHERE work_id = ? AND type = 'notificacao_enviada'").get(lastId(work)).n,
    0,
  );
  const anon = await request(ctx.base, cookieJar(), `${notice}/enviar`, { method: "POST" });
  assert.equal(anon.status, 302);
  assert.equal(db.prepare("SELECT status FROM notifications WHERE id = ?").get(noticeId).status, "aguardando_aprovacao");

  const pub = await fetch(`${ctx.base}/n/${code}`);
  assert.equal(pub.status, 404);
  assert.doesNotMatch(await pub.text(), /Aviso ainda nao aprovado/);
});

test("M13: SafeWeb fora do ar deixa o carimbo aguardando e conclui quando volta, sem duplicar", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "safeweb.fora.m13@exemplo.pi.local");
  await provider(ctx.base, "safeweb", false);
  const file = textFile("o.txt", "Obra ficticia sem carimbo ainda.");
  const work = await createWork(ctx.base, jar, "Obra pendente", file);
  const html = await (await request(ctx.base, jar, work)).text();
  assert.match(html, /aguardando/);

  const db = ctx.app.locals.db;
  const total = () => db.prepare("SELECT COUNT(*) AS n FROM timestamps").get().n;
  const waiting = () => db.prepare("SELECT COUNT(*) AS n FROM timestamps WHERE status = 'aguardando'").get().n;
  const before = total();
  assert.ok(waiting() >= 1);

  await reprocess(ctx.base);
  assert.equal(waiting() >= 1, true, "continua aguardando enquanto o fornecedor está fora");

  await provider(ctx.base, "safeweb", true);
  await reprocess(ctx.base);
  await reprocess(ctx.base);
  assert.equal(total(), before, "a nova tentativa não cria carimbo extra");
  assert.equal(waiting(), 0);
  const dup = db.prepare("SELECT idempotency_key, COUNT(*) AS n FROM timestamps GROUP BY idempotency_key HAVING n > 1").all();
  assert.equal(dup.length, 0);

  const check = await request(ctx.base, jar, `${work}/conferir`, { method: "POST", body: formWithFile({}, file) });
  assert.match(await check.text(), /<span class="ok">confere<\/span>/);
});

test("M13: ADV Sign fora do ar deixa o contrato aguardando assinatura e cria um só envelope quando volta", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "advsign.fora.m13@exemplo.pi.local");
  const work = await createWork(ctx.base, jar, "Obra contrato", textFile("o.txt", "Obra ficticia com contrato."));
  const contract = await createContract(ctx.base, jar, work, "Contrato pendente");
  const contractId = lastId(contract);
  const db = ctx.app.locals.db;

  await provider(ctx.base, "advsign", false);
  await request(ctx.base, jar, `${contract}/assinar`, { method: "POST" });
  let row = db.prepare("SELECT * FROM contracts WHERE id = ?").get(contractId);
  assert.equal(row.status, "aguardando_assinatura");
  assert.equal(row.envelope_id, null);
  assert.match(await (await request(ctx.base, jar, contract)).text(), /aguardando assinatura/);

  await reprocess(ctx.base);
  assert.equal(db.prepare("SELECT envelope_id FROM contracts WHERE id = ?").get(contractId).envelope_id, null);

  await provider(ctx.base, "advsign", true);
  await reprocess(ctx.base);
  row = db.prepare("SELECT * FROM contracts WHERE id = ?").get(contractId);
  assert.ok(row.envelope_id, "envelope criado quando a ADV Sign volta");
  const envelope = row.envelope_id;
  await reprocess(ctx.base);
  await request(ctx.base, jar, `${contract}/assinar`, { method: "POST" });
  assert.equal(db.prepare("SELECT envelope_id FROM contracts WHERE id = ?").get(contractId).envelope_id, envelope, "não cria segundo envelope");
});

test("M13: AR Online fora do ar deixa a notificação aprovada aguardando envio e envia uma vez quando volta", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "aronline.fora.m13@exemplo.pi.local");
  const work = await createWork(ctx.base, jar, "Obra envio", textFile("o.txt", "Obra ficticia com envio."));
  const contract = await createContract(ctx.base, jar, work, "Contrato envio");
  const notice = await createNotice(ctx.base, jar, contract, "Aviso com AR fora");
  const noticeId = lastId(notice);
  const db = ctx.app.locals.db;

  await provider(ctx.base, "aronline", false);
  await request(ctx.base, jar, `${notice}/aprovar`, { method: "POST" });
  assert.equal(db.prepare("SELECT status FROM notifications WHERE id = ?").get(noticeId).status, "aguardando_envio");
  assert.match(await (await request(ctx.base, jar, notice)).text(), /aguardando envio/);
  await reprocess(ctx.base);
  assert.equal(db.prepare("SELECT status FROM notifications WHERE id = ?").get(noticeId).status, "aguardando_envio");

  await provider(ctx.base, "aronline", true);
  await reprocess(ctx.base);
  await reprocess(ctx.base);
  await request(ctx.base, jar, `${notice}/enviar`, { method: "POST" });
  assert.equal(db.prepare("SELECT status FROM notifications WHERE id = ?").get(noticeId).status, "enviada");
  assert.equal(
    db.prepare("SELECT COUNT(*) AS n FROM timeline_events WHERE work_id = ? AND type = 'notificacao_enviada'").get(lastId(work)).n,
    1,
    "envio registrado uma única vez",
  );
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM notification_channels WHERE notification_id = ?").get(noticeId).n, 1);
});

test("M13: aviso automático falso, repetido ou antigo da ADV Sign é recusado e não duplica a linha do tempo", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "aviso.advsign.m13@exemplo.pi.local");
  const work = await createWork(ctx.base, jar, "Obra assinatura", textFile("o.txt", "Obra ficticia com assinatura."));
  const contract = await createContract(ctx.base, jar, work, "Contrato assinatura");
  await request(ctx.base, jar, `${contract}/assinar`, { method: "POST" });
  const db = ctx.app.locals.db;
  const row = db.prepare("SELECT * FROM contracts WHERE id = ?").get(lastId(contract));
  assert.ok(row.envelope_id);
  const secret = ctx.app.locals.config.advsignWebhookSecret;
  const body = JSON.stringify({ id: `evt_${row.envelope_id}`, type: "envelope.completed", envelope_id: row.envelope_id, external_ref: row.id });
  const post = (header, payload = body) =>
    fetch(ctx.base + "/webhooks/advsign", {
      method: "POST",
      headers: { ...(header ? { "AdvSign-Signature": header } : {}), "content-type": "application/json" },
      body: payload,
    });
  const signedEvents = () =>
    db.prepare("SELECT COUNT(*) AS n FROM timeline_events WHERE work_id = ? AND type = 'contrato_assinado'").get(lastId(work)).n;

  assert.equal((await post(null)).status, 401, "sem assinatura");
  assert.equal((await post("t=1,v1=00")).status, 401, "assinatura falsa");
  const tampered = body.replace("envelope.completed", "envelope.completed ");
  assert.equal((await post(signAdvSignPayload(secret, body), tampered)).status, 401, "corpo alterado depois de assinado");
  const wrongSecret = signAdvSignPayload("0".repeat(64), body);
  assert.equal((await post(wrongSecret)).status, 401, "assinado com outro segredo");
  assert.equal((await post(signAdvSignPayload(secret, body, Math.floor(Date.now() / 1000) - 3600))).status, 401, "aviso antigo");
  assert.equal(db.prepare("SELECT status FROM contracts WHERE id = ?").get(row.id).status, "aguardando_assinatura");
  assert.equal(signedEvents(), 0);

  assert.equal((await post(signAdvSignPayload(secret, body))).status, 200);
  assert.equal(db.prepare("SELECT status FROM contracts WHERE id = ?").get(row.id).status, "assinado");
  assert.equal(signedEvents(), 1);

  assert.equal((await post(signAdvSignPayload(secret, body))).status, 409, "aviso repetido");
  const sameEnvelopeNewId = JSON.stringify({ id: "evt_outro_id_m13", type: "envelope.completed", envelope_id: row.envelope_id, external_ref: row.id });
  assert.equal((await post(signAdvSignPayload(secret, sameEnvelopeNewId), sameEnvelopeNewId)).status, 200);
  assert.equal(signedEvents(), 1, "conclusão repetida com outro identificador não duplica a linha do tempo");
});

test("M13: arquivo alterado depois do registro aparece como não confere", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "arquivo.alterado.m13@exemplo.pi.local");
  const original = textFile("obra.txt", "Texto ficticio original da obra.");
  const work = await createWork(ctx.base, jar, "Obra conferida", original);

  const ok = await request(ctx.base, jar, `${work}/conferir`, { method: "POST", body: formWithFile({}, original) });
  const okHtml = await ok.text();
  assert.match(okHtml, /<span class="ok">confere<\/span>/);

  const changed = textFile("obra.txt", "Texto ficticio original da obra. Uma palavra mudou.");
  const bad = await request(ctx.base, jar, `${work}/conferir`, { method: "POST", body: formWithFile({}, changed) });
  const badHtml = await bad.text();
  assert.match(badHtml, /<span class="bad">não confere<\/span>/);
  assert.doesNotMatch(badHtml, /<span class="ok">confere<\/span>/);

  const oneByte = textFile("obra.txt", "Texto ficticio original da obra!");
  const bad2 = await request(ctx.base, jar, `${work}/conferir`, { method: "POST", body: formWithFile({}, oneByte) });
  assert.match(await bad2.text(), /não confere/);
});

test("M13: link público com código errado não mostra nada", async (t) => {
  const ctx = await startTestApp("test");
  t.after(() => ctx.close());
  const jar = cookieJar();
  await createClient(ctx.base, jar, "link.publico.m13@exemplo.pi.local");
  const work = await createWork(ctx.base, jar, "Obra publica", textFile("o.txt", "Obra ficticia publica."));
  const contract = await createContract(ctx.base, jar, work, "Contrato publico");
  const notice = await createNotice(ctx.base, jar, contract, "Assunto publico ficticio");
  await request(ctx.base, jar, `${notice}/aprovar`, { method: "POST" });
  const noticeHtml = await (await request(ctx.base, jar, notice)).text();
  const publicPath = noticeHtml.match(/href="(\/n\/[^"]+)"/)[1];
  const code = publicPath.split("/").pop();

  const good = await fetch(ctx.base + publicPath);
  assert.equal(good.status, 200);
  assert.match(await good.text(), /Assunto publico ficticio/);

  const wrongCodes = [
    "codigo-errado",
    code.slice(0, -1) + (code.endsWith("a") ? "b" : "a"),
    code.toUpperCase() === code ? code.toLowerCase() + "x" : code.toUpperCase(),
    "0",
  ].filter((c) => c !== code);
  for (const wrong of wrongCodes) {
    for (const suffix of ["", "/relatorio"]) {
      const r = await fetch(`${ctx.base}/n/${encodeURIComponent(wrong)}${suffix}`);
      const html = await r.text();
      assert.equal(r.status, 404, `/n/${wrong}${suffix}`);
      assert.match(html, /Nada encontrado para este código/);
      assert.doesNotMatch(html, /Assunto publico ficticio|Texto ficticio da notificacao|Parte Ficticia/);
    }
  }
});

test("M13: restauração da cópia de segurança pelos scripts traz registros, carimbos e contratos intactos, com conferência dando confere", async (t) => {
  const ctx = await startTestApp("test");
  let closed = false;
  t.after(async () => {
    if (!closed) await ctx.close();
  });
  const jar = cookieJar();
  const email = "restauracao.m13@exemplo.pi.local";
  await createClient(ctx.base, jar, email);
  const file = textFile("obra.txt", "Obra ficticia para restaurar.");
  const work = await createWork(ctx.base, jar, "Obra restaurada", file);
  await request(ctx.base, jar, `${work}/tratativa`, {
    method: "POST",
    headers: FORM,
    body: new URLSearchParams({ content: "Conversa ficticia", fact: "Combinado ficticio" }),
  });
  const contract = await createContract(ctx.base, jar, work, "Contrato restaurado");
  await request(ctx.base, jar, `${contract}/assinar`, { method: "POST" });
  await request(ctx.base, jar, `${contract}/concluir-assinatura`, { method: "POST" });
  const notice = await createNotice(ctx.base, jar, contract, "Aviso restaurado");
  await request(ctx.base, jar, `${notice}/aprovar`, { method: "POST" });

  const db = ctx.app.locals.db;
  const snapshot = () => ({
    works: db.prepare("SELECT * FROM works ORDER BY id").all(),
    versions: db.prepare("SELECT * FROM work_versions ORDER BY id").all(),
    timestamps: db.prepare("SELECT * FROM timestamps ORDER BY id").all(),
    events: db.prepare("SELECT * FROM timeline_events ORDER BY id").all(),
    contracts: db.prepare("SELECT * FROM contracts ORDER BY id").all(),
    notifications: db.prepare("SELECT * FROM notifications ORDER BY id").all(),
  });
  const before = snapshot();
  assert.equal(before.contracts[0].status, "assinado");
  assert.equal(before.notifications[0].status, "enviada");
  assert.ok(before.timestamps.length >= 3);
  assert.ok(before.timestamps.every((s) => s.status === "stamped"));

  await new Promise((resolve) => ctx.server.close(resolve));
  db.close();
  closed = true;

  const env = { ...process.env, PI_ENV: "uso", PI_DATA_DIR: ctx.dataDir };
  const backup = spawnSync(process.execPath, ["scripts/backup.mjs"], { cwd: ROOT, env, encoding: "utf8" });
  assert.equal(backup.status, 0, backup.stderr);
  const backupPath = backup.stdout.trim();
  assert.ok(fs.existsSync(path.join(backupPath, "pi.sqlite")));
  assert.ok(fs.existsSync(path.join(backupPath, "manifest.json")));

  const config = ctx.app.locals.config;
  for (const suffix of ["", "-wal", "-shm"]) fs.rmSync(`${config.dbPath}${suffix}`, { force: true });
  fs.rmSync(config.uploadDir, { recursive: true, force: true });
  fs.rmSync(config.pkiDir, { recursive: true, force: true });

  const missing = spawnSync(process.execPath, ["scripts/restore.mjs"], { cwd: ROOT, env, encoding: "utf8" });
  assert.notEqual(missing.status, 0, "restaurar sem informar a pasta deve falhar");

  const restore = spawnSync(process.execPath, ["scripts/restore.mjs", backupPath], { cwd: ROOT, env, encoding: "utf8" });
  assert.equal(restore.status, 0, restore.stderr);
  assert.match(restore.stdout, /restoredFrom/);

  const app2 = createApp({ env: "uso", dataDir: ctx.dataDir, port: 0 });
  const server2 = await new Promise((resolve) => {
    const s = app2.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const base2 = `http://127.0.0.1:${server2.address().port}`;
    const db2 = app2.locals.db;
    const after = {
      works: db2.prepare("SELECT * FROM works ORDER BY id").all(),
      versions: db2.prepare("SELECT * FROM work_versions ORDER BY id").all(),
      timestamps: db2.prepare("SELECT * FROM timestamps ORDER BY id").all(),
      events: db2.prepare("SELECT * FROM timeline_events ORDER BY id").all(),
      contracts: db2.prepare("SELECT * FROM contracts ORDER BY id").all(),
      notifications: db2.prepare("SELECT * FROM notifications ORDER BY id").all(),
    };
    assert.deepEqual(after, before, "registros, carimbos, linha do tempo, contratos e notificações iguais aos de antes");
    for (const c of after.contracts) {
      assert.equal(fs.existsSync(c.storage_path), true);
      assert.equal(fs.existsSync(c.signed_path), true);
    }

    const jar2 = cookieJar();
    const user = db2.prepare("SELECT totp_secret FROM users WHERE email = ?").get(email);
    const first = await request(base2, jar2, "/entrar", {
      method: "POST",
      headers: FORM,
      body: new URLSearchParams({ email, password: "Cliente-Ficticio-2026" }),
    });
    assert.equal(first.status, 302);
    await request(base2, jar2, "/segundo-fator", { method: "POST", headers: FORM, body: new URLSearchParams({ code: totpCode(user.totp_secret) }) });

    const check = await request(base2, jar2, `${work}/conferir`, { method: "POST", body: formWithFile({}, file) });
    assert.match(await check.text(), /<span class="ok">confere<\/span>/);
    const timeline = await (await request(base2, jar2, `${work}/linha-do-tempo`)).text();
    assert.match(timeline, /Encadeamento: <span class="ok">confere<\/span>/);
    const contractHtml = await (await request(base2, jar2, contract)).text();
    assert.match(contractHtml, /assinado na simulação/);
  } finally {
    await new Promise((resolve) => server2.close(resolve));
    app2.locals.db.close();
    fs.rmSync(ctx.dataDir, { recursive: true, force: true });
  }
});
