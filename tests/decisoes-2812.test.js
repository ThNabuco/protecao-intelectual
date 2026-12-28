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
    body: formWithFile({ title: "Obra fictícia do cofre", category: "Texto", ...extra }, file),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

const post = (fields) => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(fields),
});

test("cofre guarda o arquivo original por padrão e a tela não diz mais que a escolha está em aberto", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const form = await (await request(ctx.base, jar, "/obras/nova")).text();
  assert.match(form, /Guardar o arquivo original no cofre/);
  assert.match(form, /Registrar só o hash/);
  assert.doesNotMatch(form, /decisão em aberto/);

  const file = textFile("obra.txt", "Obra ficticia guardada no cofre.");
  const workUrl = await createWork(ctx, jar, file);
  const html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /Cofre da obra/);
  assert.match(html, /guardado no cofre/);
  assert.doesNotMatch(html, /decisão em aberto/);
  const version = ctx.app.locals.db.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(file.hash);
  assert.equal(version.file_kept, 1);
  assert.ok(fs.existsSync(version.storage_path));
});

test("registrar só o hash não guarda o arquivo original", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const file = textFile("so-hash.txt", "Obra ficticia registrada so com hash.");
  const workUrl = await createWork(ctx, jar, file, { guarda: "hash" });
  const html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /só o hash registrado/);
  assert.match(html, new RegExp(file.hash));
  const version = ctx.app.locals.db.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(file.hash);
  assert.equal(version.file_kept, 0);
  assert.equal(version.storage_path, null);
  const download = await request(ctx.base, jar, `${workUrl}/cofre/${version.id}/arquivo`);
  assert.equal(download.status, 404);
});

test("novo item no cofre gera e registra o hash, com carimbo e evento na linha do tempo", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const first = textFile("obra.txt", "Primeiro item ficticio.");
  const workUrl = await createWork(ctx, jar, first);
  const novo = textFile("revisao.txt", "Segundo item ficticio do cofre.");
  const added = await request(ctx.base, jar, `${workUrl}/cofre`, {
    method: "POST",
    body: formWithFile({ note: "versão revisada" }, novo),
  });
  assert.equal(added.status, 302);
  const html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /revisao\.txt/);
  assert.match(html, new RegExp(novo.hash));
  assert.match(html, /2 itens/);
  const db = ctx.app.locals.db;
  const item = db.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(novo.hash);
  assert.ok(item);
  assert.equal(fs.readFileSync(item.storage_path, "utf8"), "Segundo item ficticio do cofre.");
  const stamp = db.prepare("SELECT * FROM timestamps WHERE subject_type = 'work_version' AND subject_id = ?").get(item.id);
  assert.equal(stamp.status, "stamped");
  assert.equal(stamp.sha256, novo.hash);
  const timeline = await (await request(ctx.base, jar, `${workUrl}/linha-do-tempo`)).text();
  assert.match(timeline, /Item adicionado ao cofre/);

  // A conferência aceita um item posterior do cofre.
  const check = await request(ctx.base, jar, `${workUrl}/conferir`, { method: "POST", body: formWithFile({}, novo) });
  const checkHtml = await check.text();
  assert.match(checkHtml, /confere/);
  assert.match(checkHtml, /Arquivo guardado no cofre: <span class="ok">confere/);

  // Hash do navegador diferente é recusado.
  const bad = formWithFile({}, textFile("x.txt", "outro"));
  bad.set("sha256_client", "a".repeat(64));
  const rejected = await request(ctx.base, jar, `${workUrl}/cofre`, { method: "POST", body: bad });
  assert.equal(rejected.status, 400);
});

test("registro de acesso à obra mostra quem, quando e a ação, só para quem tem acesso", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const marina = await loginDemo(ctx, MARINA);
  const paulo = await loginDemo(ctx, PAULO);
  const file = textFile("obra.txt", "Obra ficticia com registro de acesso.");
  const workUrl = await createWork(ctx, marina, file);
  const version = ctx.app.locals.db.prepare("SELECT * FROM work_versions WHERE sha256_server = ?").get(file.hash);
  const download = await request(ctx.base, marina, `${workUrl}/cofre/${version.id}/arquivo`);
  assert.equal(download.status, 200);
  assert.equal(await download.text(), "Obra ficticia com registro de acesso.");
  await request(ctx.base, marina, `${workUrl}/linha-do-tempo`);

  const html = await (await request(ctx.base, marina, workUrl)).text();
  assert.match(html, /Quem acessou esta obra/);
  assert.match(html, /Marina Exemplo/);
  assert.match(html, /registrou a obra/);
  assert.match(html, /baixou arquivo do cofre/);
  assert.match(html, /abriu a linha do tempo/);
  assert.match(html, /horário de Brasília/);

  const foreign = await request(ctx.base, paulo, workUrl);
  assert.equal(foreign.status, 404);
  const foreignDownload = await request(ctx.base, paulo, `${workUrl}/cofre/${version.id}/arquivo`);
  assert.equal(foreignDownload.status, 404);
  const foreignAdd = await request(ctx.base, paulo, `${workUrl}/cofre`, { method: "POST", body: formWithFile({}, file) });
  assert.equal(foreignAdd.status, 404);

  const db = ctx.app.locals.db;
  const workId = workUrl.split("/").pop();
  const rows = db.prepare("SELECT * FROM work_access_log WHERE work_id = ?").all(workId);
  assert.ok(rows.length >= 4);
  assert.throws(() => db.prepare("DELETE FROM work_access_log WHERE work_id = ?").run(workId));
  assert.throws(() => db.prepare("UPDATE work_access_log SET action = 'x' WHERE work_id = ?").run(workId));
});

test("carimbo aparece só como Carimbo ICP-Brasil, sem ACT nem SafeWeb", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const file = textFile("obra.txt", "Obra ficticia para conferir o carimbo.");
  const workUrl = await createWork(ctx, jar, file);
  const workId = workUrl.split("/").pop();
  const check = await request(ctx.base, jar, `${workUrl}/conferir`, { method: "POST", body: formWithFile({}, file) });
  const pages = [
    await (await request(ctx.base, jar, workUrl)).text(),
    await (await request(ctx.base, jar, `${workUrl}/linha-do-tempo`)).text(),
    await check.text(),
    await (await fetch(ctx.base + "/")).text(),
    await (await fetch(ctx.base + "/cadastro")).text(),
  ];
  assert.match(pages[0], /Carimbo ICP-Brasil/);
  for (const html of pages) {
    assert.doesNotMatch(html, /SafeWeb/);
    assert.doesNotMatch(html, /Autoridade/);
    assert.doesNotMatch(html, /Timestamp Authority/);
    assert.doesNotMatch(html, /\bACT\b/);
  }
  assert.ok(workId);
});

test("integrações de assinatura: habilitar, integrar na simulação e usar no contrato", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const page = await (await request(ctx.base, jar, "/integracoes")).text();
  for (const name of ["ADV Sign", "PluroSign", "SafeWeb", "DocuSign", "Outra plataforma"]) assert.match(page, new RegExp(name));
  assert.doesNotMatch(page, /type="password"/);

  const workUrl = await createWork(ctx, jar, textFile("obra.txt", "Obra ficticia com contrato."));
  let novo = await (await request(ctx.base, jar, `${workUrl}/contratos/novo`)).text();
  assert.match(novo, /value="advsign"/);
  assert.doesNotMatch(novo, /value="docusign"/);
  assert.doesNotMatch(novo, /value="plurosign"/);

  // DocuSign ainda desabilitada: não pode ser escolhida.
  const blocked = await request(ctx.base, jar, `${workUrl}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato", signer_name: "Rita Ficticia", signer_email: "rita@demonstracao.pi.local", signature_provider: "docusign" },
      pdfFile("c.pdf"),
    ),
  });
  assert.equal(blocked.status, 400);

  for (const provider of ["docusign", "plurosign", "safeweb"]) {
    const r = await request(ctx.base, jar, `/integracoes/${provider}`, post({ acao: "integrar" }));
    assert.equal(r.status, 302);
  }
  await request(ctx.base, jar, "/integracoes/outra", post({ acao: "nome", nome: "Plataforma Fictícia X" }));
  await request(ctx.base, jar, "/integracoes/outra", post({ acao: "habilitar" }));
  const after = await (await request(ctx.base, jar, "/integracoes")).text();
  assert.match(after, /Plataforma Fictícia X/);
  assert.match(after, /integrada na simulação/);

  novo = await (await request(ctx.base, jar, `${workUrl}/contratos/novo`)).text();
  for (const key of ["advsign", "docusign", "plurosign", "safeweb", "outra"]) assert.match(novo, new RegExp(`value="${key}"`));
  assert.match(novo, /Com certificado ICP-Brasil/);
  assert.match(novo, /Sem certificado ICP-Brasil/);

  const created = await request(ctx.base, jar, `${workUrl}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato DocuSign fictício", signer_name: "Rita Ficticia", signer_email: "rita@demonstracao.pi.local", signature_provider: "docusign" },
      pdfFile("c.pdf"),
    ),
  });
  assert.equal(created.status, 302);
  const contractUrl = created.headers.get("location");
  const contractHtml = await (await request(ctx.base, jar, contractUrl)).text();
  assert.match(contractHtml, /Plataforma de assinatura:<\/strong> DocuSign/);

  const icp = await request(ctx.base, jar, `${workUrl}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato PluroSign fictício", signer_name: "Rita Ficticia", signer_email: "rita@demonstracao.pi.local", signature_provider: "plurosign" },
      pdfFile("c2.pdf"),
    ),
  });
  const icpHtml = await (await request(ctx.base, jar, icp.headers.get("location"))).text();
  assert.match(icpHtml, /Plataforma de assinatura:<\/strong> PluroSign/);
  assert.match(icpHtml, /com certificado ICP-Brasil/);

  // Outra conta não vê a configuração desta conta.
  const paulo = await loginDemo(ctx, PAULO);
  const pauloNovo = await (await request(ctx.base, paulo, `${workUrl}/contratos/novo`)).text();
  assert.equal((await request(ctx.base, paulo, `${workUrl}/contratos/novo`)).status, 404);
  const pauloPage = await (await request(ctx.base, paulo, "/integracoes")).text();
  assert.doesNotMatch(pauloPage, /Plataforma Fictícia X/);
  assert.ok(pauloNovo);

  // Desabilitar tira a opção.
  await request(ctx.base, jar, "/integracoes/docusign", post({ acao: "desabilitar" }));
  novo = await (await request(ctx.base, jar, `${workUrl}/contratos/novo`)).text();
  assert.doesNotMatch(novo, /value="docusign"/);
});

test("telas novas não usam textos proibidos e não falam de prazo de guarda", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx, MARINA);
  const workUrl = await createWork(ctx, jar, textFile("obra.txt", "Obra ficticia textos."));
  const forbidden = ["validade jurídica", "laudo", "inviolável", "autoria", "titularidade", "primeiro registro", "garante", "stj validou", "dossiê", "cartório", "fé pública", "blindada", "bry", "leitura"];
  for (const pathname of ["/integracoes", workUrl, "/obras/nova", `${workUrl}/contratos/novo`, "/"]) {
    const response = pathname === "/" ? await fetch(ctx.base + pathname) : await request(ctx.base, jar, pathname);
    const html = (await response.text()).toLowerCase();
    for (const word of forbidden) assert.equal(html.includes(word), false, `${pathname} contém ${word}`);
    assert.doesNotMatch(html, /\b\d+\s*(meses|anos)\b/);
  }
});
