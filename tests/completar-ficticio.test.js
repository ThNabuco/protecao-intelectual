import test from "node:test";
import assert from "node:assert/strict";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";
import { FORBIDDEN_UI } from "../src/copy.js";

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

function assertClean(html, where) {
  const lower = html.toLowerCase();
  for (const word of FORBIDDEN_UI) assert.equal(lower.includes(word), false, where + " contém " + word);
  assert.equal(/\blido\b/.test(lower), false, where + " contém lido");
  assert.equal(lower.includes("leitura"), false, where + " contém leitura");
}

async function createWork(ctx, jar) {
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra fictícia completa", category: "Música" }, textFile("obra.txt", "Obra ficticia.")),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

test("planos fictícios: nomes, preços, meio de pagamento e nota fiscal marcados como fictícios", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  let page = await (await request(ctx.base, jar, "/planos")).text();
  assert.match(page, /Plano Essencial \(fictício\)/);
  assert.match(page, /Plano Profissional \(fictício\)/);
  assert.match(page, /R\$ 49,00 por mês \(fictício\)/);
  assert.match(page, /aguardam decisão do Thiago/);
  assert.match(page, /name="_csrf"/);
  assertClean(page, "/planos");

  let r = await request(ctx.base, jar, "/planos/pagamento", post({ meio: "pix" }));
  assert.match(decodeURIComponent(r.headers.get("location")), /Meio de pagamento fictício guardado/);
  r = await request(ctx.base, jar, "/planos/pagamento", post({ meio: "dinheiro" }));
  assert.match(decodeURIComponent(r.headers.get("location")), /Escolha um dos meios/);
  await request(ctx.base, jar, "/planos/contratar", post({ plano: "opcao-1" }));
  await request(ctx.base, jar, "/planos/trocar", post({ plano: "opcao-2" }));
  await request(ctx.base, jar, "/planos/cancelar", post({}));
  page = await (await request(ctx.base, jar, "/planos")).text();
  assert.match(page, /Pix \(fictício, simulado\)/);
  assert.match(page, /FAT-FICTICIA-0001/);
  assert.match(page, /FAT-FICTICIA-0002/);
  assert.match(page, /FAT-FICTICIA-0003/);
  assert.match(page, /nota fiscal fictícia, sem emissão real/);
  assert.match(page, /R\$ 149,00 \(fictício\)/);
  assertClean(page, "/planos logado");
  const rows = ctx.app.locals.db.prepare("SELECT action, invoice_number FROM plan_events ORDER BY rowid").all();
  assert.deepEqual(rows.map((x) => x.action), ["contratar", "trocar", "cancelar"]);
});

test("central de ajuda: canal, prazo e ferramenta fictícios, chamado só registrado", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const help = await (await request(ctx.base, jar, "/ajuda")).text();
  assert.match(help, /Canal de abertura do chamado/);
  assert.match(help, /Prazo de resposta/);
  assert.match(help, /Ferramenta de atendimento/);
  assert.equal((help.match(/fictício, a resolver depois/g) || []).length >= 3, true);
  assert.match(help, /não é respondido como parecer/);
  assertClean(help, "/ajuda");
  const r = await request(ctx.base, jar, "/ajuda/chamados", post({ tipo: "cobranca", assunto: "Plano fictício", mensagem: "Mensagem fictícia." }));
  assert.match(decodeURIComponent(r.headers.get("location")), /Protocolo CH-/);
  const list = await (await request(ctx.base, jar, "/ajuda")).text();
  assert.match(list, /protocolo CH-/);
  assert.match(list, /registrado localmente, sem envio/);
});

test("convite simulado aos coautores: tela local para confirmar ou recusar", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const workUrl = await createWork(ctx, jar);
  await request(ctx.base, jar, workUrl + "/declaracao", post({
    responsavel: "Clara Fictícia",
    qualidade: "autor",
    coautor_nome_1: "Davi Fictício",
    coautor_percentual_1: "40",
    coautor_nome_2: "Eva Fictícia",
    coautor_percentual_2: "60",
    convidar_coautores: "1",
  }));
  let html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /Convite simulado/);
  const links = [...html.matchAll(/href="(\/convite-coautor\/[a-f0-9]+)"/g)].map((m) => m[1]);
  assert.equal(links.length, 2);
  const invite = await fetch(ctx.base + links[0]);
  assert.equal(invite.status, 200);
  const inviteHtml = await invite.text();
  assert.match(inviteHtml, /Davi Fictício/);
  assert.match(inviteHtml, /Confirmar a declaração \(simulado\)/);
  assert.match(inviteHtml, /ainda sem resposta/);
  assertClean(inviteHtml, "convite");

  let r = await request(ctx.base, null, links[0], post({ resposta: "confirmar" }));
  assert.equal(r.status, 302);
  r = await request(ctx.base, null, links[1], post({ resposta: "recusar" }));
  assert.equal(r.status, 302);
  html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /confirmou \(simulado\)/);
  assert.match(html, /recusou \(simulado\)/);

  // Guardar de novo mantém a resposta do coautor que continua na declaração.
  await request(ctx.base, jar, workUrl + "/declaracao", post({
    responsavel: "Clara Fictícia",
    qualidade: "autor",
    coautor_nome_1: "Davi Fictício",
    coautor_percentual_1: "50",
    convidar_coautores: "1",
  }));
  const rows = ctx.app.locals.db.prepare("SELECT coauthor_name, status, percentage FROM coauthor_invites").all();
  assert.deepEqual(rows, [{ coauthor_name: "Davi Fictício", status: "confirmado", percentage: "50" }]);
  assert.equal((await fetch(ctx.base + "/convite-coautor/" + "0".repeat(64))).status, 404);

  await request(ctx.base, jar, workUrl + "/declaracao", post({ responsavel: "Clara Fictícia", qualidade: "autor", coautor_nome_1: "Davi Fictício" }));
  assert.equal(ctx.app.locals.db.prepare("SELECT COUNT(*) AS n FROM coauthor_invites").get().n, 0);
});

test("AR Online: logo local e formato fictício da prova, sem dizer que é o formato real", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const logo = await fetch(ctx.base + "/ar-online-logo.svg");
  assert.equal(logo.status, 200);
  const jar = await loginDemo(ctx);
  const workUrl = await createWork(ctx, jar);
  const contract = await request(ctx.base, jar, workUrl + "/contratos", {
    method: "POST",
    body: formWithFile({ title: "Contrato fictício", signer_name: "Parte Ficticia", signer_email: "parte@demonstracao.pi.local" }, pdfFile("c.pdf")),
  });
  const contractUrl = contract.headers.get("location");
  await request(ctx.base, jar, contractUrl + "/assinar", { method: "POST" });
  await request(ctx.base, jar, contractUrl + "/concluir-assinatura", { method: "POST" });
  const notice = await request(ctx.base, jar, contractUrl + "/notificacoes", post({
    subject: "Aviso fictício", body: "Texto fictício.", recipient_name: "Rita Ficticia", recipient_email: "rita@demonstracao.pi.local", channel_email: "1",
  }));
  const noticeUrl = notice.headers.get("location");
  await request(ctx.base, jar, noticeUrl + "/aprovar", { method: "POST" });
  const after = await (await request(ctx.base, jar, noticeUrl)).text();
  const code = after.match(/href="(\/n\/[^"\/]+)"/)[1];
  assert.match(after, /ar-online-logo\.svg/);
  assert.match(after, /prova-ficticia\.exemplo\.invalid/);
  assert.match(after, /Não é o formato real da AR Online/);
  const proof = await (await fetch(ctx.base + code + "/prova")).text();
  assert.match(proof, /ar-online-logo\.svg/);
  assert.match(proof, /Formato fictício/);
  assert.match(proof, /formato real do link da prova da AR Online continua em aberto/);
  assertClean(proof, "prova");
});

test("proteção dos formulários e cabeçalhos de segurança", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const home = await fetch(ctx.base + "/");
  assert.equal(home.headers.get("x-content-type-options"), "nosniff");
  assert.equal(home.headers.get("x-frame-options"), "DENY");
  assert.match(home.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
  assert.equal(home.headers.get("referrer-policy"), "same-origin");
  const css = await fetch(ctx.base + "/app.css");
  assert.equal(css.headers.get("x-content-type-options"), "nosniff");

  const jar = await loginDemo(ctx);
  const page = await (await request(ctx.base, jar, "/obras/nova")).text();
  const token = page.match(/name="_csrf" value="([a-f0-9]{48})"/)[1];
  const cookieToken = jar.header().match(/pi_csrf=([a-f0-9]{48})/)[1];
  assert.equal(token, cookieToken);
  const multipart = await (await request(ctx.base, jar, "/painel")).text();
  assert.equal(typeof multipart, "string");

  const cross = await request(ctx.base, jar, "/planos/contratar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin: "http://outro-site.exemplo" },
    body: new URLSearchParams({ plano: "opcao-1", _csrf: token }),
  });
  assert.equal(cross.status, 403);
  const wrong = await request(ctx.base, jar, "/planos/contratar", post({ plano: "opcao-1", _csrf: "f".repeat(48) }));
  assert.equal(wrong.status, 403);
  assert.equal(ctx.app.locals.db.prepare("SELECT COUNT(*) AS n FROM plan_events").get().n, 0);

  const ok = await request(ctx.base, jar, "/planos/contratar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin: ctx.base },
    body: new URLSearchParams({ plano: "opcao-1", _csrf: token }),
  });
  assert.equal(ok.status, 302);

  const form = await (await request(ctx.base, jar, "/obras/nova")).text();
  assert.match(form, /enctype="multipart\/form-data"><input type="hidden" name="_csrf"/);
  const badFile = formWithFile({ title: "Obra", category: "Texto", _csrf: "a".repeat(48) }, textFile("obra.txt", "x"));
  const badUpload = await request(ctx.base, jar, "/obras", { method: "POST", body: badFile });
  assert.equal(badUpload.status, 403);
  const goodFile = formWithFile({ title: "Obra", category: "Texto", _csrf: token }, textFile("obra.txt", "x"));
  const goodUpload = await request(ctx.base, jar, "/obras", { method: "POST", body: goodFile });
  assert.equal(goodUpload.status, 302);

  const big = { name: "grande.txt", buffer: Buffer.alloc(16 * 1024 * 1024 + 10, 97) };
  const tooBig = await request(ctx.base, jar, "/obras", { method: "POST", body: formWithFile({ title: "Grande", category: "Texto" }, big) });
  assert.equal(tooBig.status, 400);
  assert.match(await tooBig.text(), /passa do limite de 15 MB/);
});
