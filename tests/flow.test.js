import test from "node:test";
import assert from "node:assert/strict";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";
import { totpCode } from "../src/totp.js";
import { signAdvSignPayload } from "../src/webhook.js";

test("fluxo principal da demonstração", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = cookieJar();

  const signup = await request(ctx.base, jar, "/cadastro", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      name: "Clara Ficticia",
      email: "clara.ficticia@demonstracao.pi.local",
      password: "Demo-Clara-2026",
      terms: "1",
      disclaimer: "1",
    }),
  });
  assert.equal(signup.status, 302);

  const user = ctx.app.locals.db.prepare("SELECT * FROM users WHERE email = ?").get("clara.ficticia@demonstracao.pi.local");
  const activatePage = await request(ctx.base, jar, "/segundo-fator");
  const activateHtml = await activatePage.text();
  const secretMatch = activateHtml.match(/Segredo para o aplicativo autenticador: <span class="mono">([^<]+)<\/span>/);
  assert.ok(secretMatch);
  const secret = secretMatch[1];
  const activated = await request(ctx.base, jar, "/segundo-fator/ativar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ code: totpCode(secret) }),
  });
  assert.equal(activated.status, 302);

  const workFile = textFile("obra.txt", "Texto ficticio da obra de Clara.");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Caderno de Clara", category: "Texto" }, workFile),
  });
  assert.equal(created.status, 302);
  const workUrl = created.headers.get("location");
  const workPage = await request(ctx.base, jar, workUrl);
  const workHtml = await workPage.text();
  assert.match(workHtml, new RegExp(workFile.hash));
  assert.match(workHtml, /Carimbo ICP-Brasil/); // texto do carimbo mudou por decisão de 28/12/2026
  assert.match(workHtml, /Número de série/);

  const workId = workUrl.split("/").pop();
  const checkOk = await request(ctx.base, jar, `/obras/${workId}/conferir`, {
    method: "POST",
    body: formWithFile({}, workFile),
  });
  assert.match(await checkOk.text(), /confere/);

  const changed = textFile("obra.txt", "Texto ficticio da obra de Clara. alterado");
  const checkBad = await request(ctx.base, jar, `/obras/${workId}/conferir`, {
    method: "POST",
    body: formWithFile({}, changed),
  });
  assert.match(await checkBad.text(), /não confere/);

  await request(ctx.base, jar, `/obras/${workId}/tratativa`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ content: "Conversa ficticia", fact: "Pedido de combinado", started_outside: "1" }),
  });
  const timeline = await request(ctx.base, jar, `/obras/${workId}/linha-do-tempo`);
  const timelineHtml = await timeline.text();
  assert.match(timelineHtml, /Arquivo registrado/);
  assert.match(timelineHtml, /Início de tratativa/);
  assert.match(timelineHtml, /Quem viu esta linha do tempo/);
  assert.match(timelineHtml, /Clara Ficticia/);

  const contractFile = pdfFile("contrato.pdf");
  const contractCreated = await request(ctx.base, jar, `/obras/${workId}/contratos`, {
    method: "POST",
    body: formWithFile(
      { title: "Contrato ficticio", signer_name: "Rita Ficticia", signer_email: "rita.ficticia@demonstracao.pi.local" },
      contractFile,
    ),
  });
  const contractUrl = contractCreated.headers.get("location");
  await request(ctx.base, jar, `${contractUrl}/assinar`, { method: "POST" });
  await request(ctx.base, jar, `${contractUrl}/concluir-assinatura`, { method: "POST" });
  const contractPage = await request(ctx.base, jar, contractUrl);
  const contractHtml = await contractPage.text();
  assert.match(contractHtml, /assinado na simulação/);
  assert.match(contractHtml, /Assinatura simulada/);
  assert.match(contractHtml, /Plataforma de assinatura:<\/strong> ADV Sign/); // em 28/12/2026 a tela passou a dizer se o fluxo usa certificado ICP-Brasil

  const noticeCreated = await request(ctx.base, jar, `${contractUrl}/notificacoes`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      subject: "Aviso ficticio",
      body: "Texto ficticio da notificacao.",
      recipient_name: "Rita Ficticia",
      recipient_email: "rita.ficticia@demonstracao.pi.local",
      recipient_phone: "11900000000",
      channel_email: "1",
    }),
  });
  const noticeUrl = noticeCreated.headers.get("location");
  const before = await request(ctx.base, jar, noticeUrl);
  assert.match(await before.text(), /aguardando aprovação/);
  await request(ctx.base, jar, `${noticeUrl}/aprovar`, { method: "POST" });
  const after = await request(ctx.base, jar, noticeUrl);
  const afterHtml = await after.text();
  assert.match(afterHtml, /enviada na simulação/);
  const publicPath = afterHtml.match(/href="(\/n\/[^"]+)"/)[1];
  const publicPage = await fetch(ctx.base + publicPath);
  const publicHtml = await publicPage.text();
  assert.equal(publicPage.status, 200);
  assert.match(publicHtml, /Aviso ficticio/);
  assert.doesNotMatch(publicHtml, /rita.ficticia@demonstracao.pi.local/);
  assert.doesNotMatch(publicHtml, /11900000000/);
  assert.match(publicHtml, /Relatório de evidências/);
});

test("contas fictícias já preenchidas entram com segundo fator", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = cookieJar();
  const secret = demoSecret(ctx.app, "marina.exemplo@demonstracao.pi.local");
  await login(ctx.base, jar, "marina.exemplo@demonstracao.pi.local", "Demo-Marina-2026", secret);
  const painel = await request(ctx.base, jar, "/painel");
  assert.equal(painel.status, 200);
  assert.match(await painel.text(), /Marina Exemplo/);
});

test("cliente A não vê obra do cliente B", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const marina = cookieJar();
  const paulo = cookieJar();
  await login(ctx.base, marina, "marina.exemplo@demonstracao.pi.local", "Demo-Marina-2026", demoSecret(ctx.app, "marina.exemplo@demonstracao.pi.local"));
  await login(ctx.base, paulo, "paulo.ficticio@demonstracao.pi.local", "Demo-Paulo-2026", demoSecret(ctx.app, "paulo.ficticio@demonstracao.pi.local"));
  const file = textFile("obra.txt", "Obra ficticia da Marina");
  const created = await request(ctx.base, marina, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra da Marina", category: "Texto" }, file),
  });
  const workUrl = created.headers.get("location");
  const foreign = await request(ctx.base, paulo, workUrl);
  assert.equal(foreign.status, 404);
});

test("arquivo perigoso é recusado", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = cookieJar();
  await login(ctx.base, jar, "marina.exemplo@demonstracao.pi.local", "Demo-Marina-2026", demoSecret(ctx.app, "marina.exemplo@demonstracao.pi.local"));
  const evil = { name: "virus.exe", buffer: Buffer.from("MZ fake"), hash: "00" };
  const response = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Arquivo ruim", category: "Outro" }, evil),
  });
  assert.equal(response.status, 400);
  assert.match(await response.text(), /recusado/);
});

test("fornecedor fora do ar deixa o registro aguardando e não duplica", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = cookieJar();
  await login(ctx.base, jar, "marina.exemplo@demonstracao.pi.local", "Demo-Marina-2026", demoSecret(ctx.app, "marina.exemplo@demonstracao.pi.local"));
  await request(ctx.base, jar, "/teste/fornecedor", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: "safeweb", available: false }),
  });
  const file = textFile("obra.txt", "Obra sem carimbo ainda");
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra pendente", category: "Texto" }, file),
  });
  const workHtml = await (await request(ctx.base, jar, created.headers.get("location"))).text();
  assert.match(workHtml, /aguardando/);
  const countBefore = ctx.app.locals.db.prepare("SELECT COUNT(*) AS n FROM timestamps").get().n;
  await request(ctx.base, jar, "/teste/fornecedor", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: "safeweb", available: true }),
  });
  await request(ctx.base, jar, "/teste/reprocessar", { method: "POST" });
  const countAfter = ctx.app.locals.db.prepare("SELECT COUNT(*) AS n FROM timestamps").get().n;
  assert.equal(countAfter, countBefore);
  const stamped = ctx.app.locals.db.prepare("SELECT COUNT(*) AS n FROM timestamps WHERE status = 'stamped'").get().n;
  assert.equal(stamped, countAfter);
});

test("aviso da ADV Sign falso, repetido ou antigo é recusado", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const body = JSON.stringify({ id: "evt_teste_1", type: "envelope.completed", envelope_id: "env_x", external_ref: "ctr_x" });
  const secret = ctx.app.locals.config.advsignWebhookSecret;
  const good = signAdvSignPayload(secret, body);
  const fake = await fetch(ctx.base + "/webhooks/advsign", {
    method: "POST",
    headers: { "AdvSign-Signature": "t=1,v1=00", "content-type": "application/json" },
    body,
  });
  assert.equal(fake.status, 401);

  const oldHeader = signAdvSignPayload(secret, body, Math.floor(Date.now() / 1000) - 3600);
  const old = await fetch(ctx.base + "/webhooks/advsign", {
    method: "POST",
    headers: { "AdvSign-Signature": oldHeader, "content-type": "application/json" },
    body,
  });
  assert.equal(old.status, 401);

  const first = await fetch(ctx.base + "/webhooks/advsign", {
    method: "POST",
    headers: { "AdvSign-Signature": good, "content-type": "application/json" },
    body,
  });
  assert.equal(first.status, 200);
  const repeat = await fetch(ctx.base + "/webhooks/advsign", {
    method: "POST",
    headers: { "AdvSign-Signature": signAdvSignPayload(secret, body), "content-type": "application/json" },
    body,
  });
  assert.equal(repeat.status, 409);
});

test("notificação não aprovada não sai", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = cookieJar();
  await login(ctx.base, jar, "marina.exemplo@demonstracao.pi.local", "Demo-Marina-2026", demoSecret(ctx.app, "marina.exemplo@demonstracao.pi.local"));
  const workFile = textFile("obra.txt", "Obra para notificacao");
  const work = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra aviso", category: "Texto" }, workFile),
  });
  const workId = work.headers.get("location").split("/").pop();
  const contract = await request(ctx.base, jar, `/obras/${workId}/contratos`, {
    method: "POST",
    body: formWithFile({ title: "Contrato aviso", signer_name: "Rita", signer_email: "rita@demonstracao.pi.local" }, pdfFile("c.pdf")),
  });
  const notice = await request(ctx.base, jar, `${contract.headers.get("location")}/notificacoes`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      subject: "Ainda nao aprovada",
      body: "Texto",
      recipient_name: "Rita",
      recipient_email: "rita@demonstracao.pi.local",
      channel_email: "1",
    }),
  });
  const forced = await request(ctx.base, jar, `${notice.headers.get("location")}/enviar`, { method: "POST" });
  assert.equal(forced.status, 400);
});

test("telas não usam textos proibidos", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const pages = ["/", "/entrar", "/cadastro"];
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
  for (const path of pages) {
    const html = (await (await fetch(ctx.base + path)).text()).toLowerCase();
    for (const word of forbidden) assert.equal(html.includes(word), false, `${path} contém ${word}`);
    assert.equal(/\bbry\b/.test(html), false, `${path} contém BRy`);
    assert.equal(/\blido\b/.test(html), false);
  }
});
