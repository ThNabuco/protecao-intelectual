import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";

const MARINA = "marina.exemplo@demonstracao.pi.local";
const PAULO = "paulo.ficticio@demonstracao.pi.local";

async function loginDemo(ctx, email) {
  const jar = cookieJar();
  const password = email === MARINA ? "Demo-Marina-2026" : "Demo-Paulo-2026";
  await login(ctx.base, jar, email, password, demoSecret(ctx.app, email));
  return jar;
}

async function createWork(ctx, jar, file, extra = {}) {
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra fictícia do juiz", category: "Texto", ...extra }, file),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

const post = (fields) => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(fields),
});

async function createContract(ctx, jar, workUrl, provider, title) {
  const created = await request(ctx.base, jar, `${workUrl}/contratos`, {
    method: "POST",
    body: formWithFile({ title, signer_name: "Rita Ficticia", signer_email: "rita@demonstracao.pi.local", signature_provider: provider }, pdfFile("c.pdf")),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

function headerPill(html) {
  return html.slice(html.indexOf("work-head-top"), html.indexOf('<dl class="facts"'));
}

test("obra só com hash passa a mostrar o cofre no cabeçalho quando entra um item com o arquivo original", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const workUrl = await createWork(ctx, jar, textFile("so-hash.txt", "Obra ficticia so com hash."), { guarda: "hash" });
  let html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(headerPill(html), /só o hash registrado/);
  assert.doesNotMatch(headerPill(html), /Arquivo original guardado no cofre/);

  const added = await request(ctx.base, jar, `${workUrl}/cofre`, { method: "POST", body: formWithFile({ note: "original" }, textFile("original.txt", "Arquivo original ficticio.")) });
  assert.equal(added.status, 302);
  html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(headerPill(html), /Arquivo original guardado no cofre/);
  assert.doesNotMatch(headerPill(html), /só o hash registrado/);
  assert.match(html, /2 itens · 1 com o arquivo original guardado/);

  const keptUrl = await createWork(ctx, jar, textFile("cofre.txt", "Obra ficticia no cofre."));
  const keptHtml = await (await request(ctx.base, jar, keptUrl)).text();
  assert.match(headerPill(keptHtml), /Arquivo original guardado no cofre/);
});

test("página do contrato não classifica DocuSign nem Outra plataforma quanto ao certificado ICP-Brasil", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  for (const provider of ["docusign", "outra", "advsign", "plurosign"]) {
    await request(ctx.base, jar, `/integracoes/${provider}`, post({ acao: "habilitar" }));
  }
  const workUrl = await createWork(ctx, jar, textFile("obra.txt", "Obra ficticia contrato."));
  for (const [provider, name] of [["docusign", "DocuSign"], ["outra", "Outra plataforma"]]) {
    const url = await createContract(ctx, jar, workUrl, provider, `Contrato ${name}`);
    const html = await (await request(ctx.base, jar, url)).text();
    assert.match(html, new RegExp(`Plataforma de assinatura:</strong> ${name}`));
    assert.doesNotMatch(html, /sem certificado ICP-Brasil/);
    assert.doesNotMatch(html, /com certificado ICP-Brasil/);
  }
  const adv = await (await request(ctx.base, jar, await createContract(ctx, jar, workUrl, "advsign", "Contrato ADV"))).text();
  assert.match(adv, /sem certificado ICP-Brasil/);
  const pluro = await (await request(ctx.base, jar, await createContract(ctx, jar, workUrl, "plurosign", "Contrato Pluro"))).text();
  assert.match(pluro, /com certificado ICP-Brasil/);
});

test("contrato em plataforma externa recebe o arquivo assinado fora e guarda o SHA-256 dele", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  await request(ctx.base, jar, "/integracoes/docusign", post({ acao: "habilitar" }));
  const workUrl = await createWork(ctx, jar, textFile("obra.txt", "Obra ficticia assinatura fora."));
  const url = await createContract(ctx, jar, workUrl, "docusign", "Contrato DocuSign fictício");
  let html = await (await request(ctx.base, jar, url)).text();
  assert.match(html, /Receber contrato assinado fora/);
  assert.doesNotMatch(html, /assinatura simulada \(DocuSign\)/);

  const signed = pdfFile("contrato-assinado.pdf", "contrato ficticio assinado fora");
  const sent = await request(ctx.base, jar, `${url}/assinado-fora`, { method: "POST", body: formWithFile({}, signed) });
  assert.equal(sent.status, 302);
  const db = ctx.app.locals.db;
  const contractId = url.split("/").pop();
  const contract = db.prepare("SELECT * FROM contracts WHERE id = ?").get(contractId);
  assert.equal(contract.status, "assinado");
  assert.equal(contract.signed_sha256, signed.hash);
  assert.equal(fs.readFileSync(contract.signed_path).toString("utf8"), signed.buffer.toString("utf8"));

  html = await (await request(ctx.base, jar, url)).text();
  assert.match(html, /arquivo assinado fora recebido \(DocuSign\)/);
  assert.match(html, new RegExp(signed.hash));
  assert.match(html, /contrato-assinado\.pdf/);
  assert.doesNotMatch(html, /Receber contrato assinado fora/);

  const timeline = await (await request(ctx.base, jar, `${workUrl}/linha-do-tempo`)).text();
  assert.match(timeline, /Contrato assinado fora recebido/);
  const event = db.prepare("SELECT * FROM timeline_events WHERE work_id = ? AND type = 'contrato_assinado_fora'").get(workUrl.split("/").pop());
  assert.ok(event);
  const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'timeline_event' AND subject_id = ?").get(event.id);
  assert.equal(stamp.status, "stamped");

  const other = await createContract(ctx, jar, workUrl, "docusign", "Outro contrato DocuSign");
  const bad = formWithFile({}, signed);
  bad.set("sha256_client", "a".repeat(64));
  assert.equal((await request(ctx.base, jar, `${other}/assinado-fora`, { method: "POST", body: bad })).status, 400);
  const paulo = await loginDemo(ctx, PAULO);
  assert.equal((await request(ctx.base, paulo, `${other}/assinado-fora`, { method: "POST", body: formWithFile({}, signed) })).status, 404);

  const adv = await createContract(ctx, jar, workUrl, "advsign", "Contrato ADV");
  assert.equal((await request(ctx.base, jar, `${adv}/assinado-fora`, { method: "POST", body: formWithFile({}, signed) })).status, 400);
  const advHtml = await (await request(ctx.base, jar, adv)).text();
  assert.match(advHtml, /Enviar para assinatura simulada \(ADV Sign\)/);
});

test("relatório público mostra a hora do envio no horário de Brasília", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const workUrl = await createWork(ctx, jar, textFile("obra.txt", "Obra ficticia relatorio."));
  const url = await createContract(ctx, jar, workUrl, "advsign", "Contrato relatório");
  await request(ctx.base, jar, `${url}/assinar`, post({}));
  await request(ctx.base, jar, `${url}/concluir-assinatura`, post({}));
  const n = await request(ctx.base, jar, `${url}/notificacoes`, post({
    subject: "Aviso fictício", body: "Texto fictício", recipient_name: "Rita Ficticia", recipient_email: "rita@demonstracao.pi.local", channel_email: "1",
  }));
  assert.equal(n.status, 302);
  const nUrl = n.headers.get("location");
  await request(ctx.base, jar, `${nUrl}/aprovar`, post({}));
  const nHtml = await (await request(ctx.base, jar, nUrl)).text();
  const code = nHtml.match(/\/n\/([A-Za-z0-9_-]+)\/relatorio/)?.[1];
  assert.ok(code, "código público");
  const report = await (await fetch(`${ctx.base}/n/${code}/relatorio`)).text();
  const line = report.match(/Hora do envio simulado: ([^<]*)</)?.[1];
  assert.ok(line, "linha da hora");
  assert.match(line, /^\d{2}\/\d{2}\/\d{4},? \d{2}:\d{2} \(horário de Brasília\)$/);
  assert.doesNotMatch(report, /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/);
});
