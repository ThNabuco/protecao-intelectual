
import test from "node:test";
import assert from "node:assert/strict";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";
import { CATEGORIES, DISCLAIMER, FORBIDDEN_UI } from "../src/copy.js";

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

async function createWork(ctx, jar, category = "Texto") {
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra fictícia da tarde", category }, textFile("obra.txt", "Obra ficticia das decisoes da tarde.")),
  });
  assert.equal(created.status, 302);
  return created.headers.get("location");
}

async function sentNotification(ctx, jar, channels) {
  const workUrl = await createWork(ctx, jar);
  const contract = await request(ctx.base, jar, workUrl + "/contratos", {
    method: "POST",
    body: formWithFile({ title: "Contrato fictício", signer_name: "Parte Ficticia", signer_email: "parte@demonstracao.pi.local" }, pdfFile("c.pdf")),
  });
  const contractUrl = contract.headers.get("location");
  await request(ctx.base, jar, contractUrl + "/assinar", { method: "POST" });
  await request(ctx.base, jar, contractUrl + "/concluir-assinatura", { method: "POST" });
  const notice = await request(ctx.base, jar, contractUrl + "/notificacoes", post({
    subject: "Aviso fictício",
    body: "Texto fictício.",
    recipient_name: "Rita Ficticia",
    recipient_email: "rita@demonstracao.pi.local",
    recipient_phone: "11900000000",
    ...channels,
  }));
  const noticeUrl = notice.headers.get("location");
  const before = await (await request(ctx.base, jar, noticeUrl)).text();
  await request(ctx.base, jar, noticeUrl + "/aprovar", { method: "POST" });
  const after = await (await request(ctx.base, jar, noticeUrl)).text();
  const code = after.match(/href="(\/n\/[^"\/]+)"/)[1];
  return { workUrl, contractUrl, noticeUrl, before, after, code };
}

function assertClean(html, where) {
  const lower = html.toLowerCase();
  for (const word of FORBIDDEN_UI) assert.equal(lower.includes(word), false, where + " contém " + word);
  assert.equal(/\blido\b/.test(lower), false, where + " contém lido");
  assert.equal(lower.includes("leitura"), false, where + " contém leitura");
  assert.equal(lower.includes("inpi"), false, where + " contém INPI");
}

test("central de ajuda aparece no fluxo, com perguntas frequentes e triagem de chamado", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const home = await (await fetch(ctx.base + "/")).text();
  assert.match(home, /href="\/ajuda"/);
  const jar = await loginDemo(ctx);
  const painel = await (await request(ctx.base, jar, "/painel")).text();
  assert.match(painel, /href="\/ajuda"/);
  const help = await (await request(ctx.base, jar, "/ajuda")).text();
  assert.match(help, /Perguntas frequentes/);
  assert.match(help, /Abrir um chamado/);
  for (const label of ["Dúvida de uso", "Problema técnico", "Cobrança e plano", "Conteúdo jurídico"]) assert.match(help, new RegExp(label));
  assert.match(help, /não é respondido como parecer/);
  assert.match(help, /atendimento do André fica à parte/);
  assert.doesNotMatch(help, /prazo de resposta de|horas úteis|Chatwoot|Zendesk/i);
  assertClean(help, "/ajuda");

  const legal = await request(ctx.base, jar, "/ajuda/chamados", post({ tipo: "juridico", assunto: "Dúvida fictícia", mensagem: "Mensagem fictícia." }));
  assert.equal(legal.status, 302);
  assert.match(decodeURIComponent(legal.headers.get("location")), /não é respondido como parecer/);
  const uso = await request(ctx.base, jar, "/ajuda/chamados", post({ tipo: "uso", assunto: "Como registro", mensagem: "Mensagem fictícia." }));
  assert.equal(uso.status, 302);
  const bad = await request(ctx.base, jar, "/ajuda/chamados", post({ tipo: "outro", assunto: "x", mensagem: "y" }));
  assert.equal(bad.status, 400);
  const list = await (await request(ctx.base, jar, "/ajuda")).text();
  assert.match(list, /Dúvida fictícia/);
  assert.match(list, /não respondido como parecer/);
  const rows = ctx.app.locals.db.prepare("SELECT kind FROM support_tickets ORDER BY rowid").all().map((r) => r.kind);
  assert.deepEqual(rows, ["juridico", "uso"]);

  const anon = await request(ctx.base, null, "/ajuda/chamados", post({ tipo: "tecnico", assunto: "Falha fictícia", mensagem: "Mensagem fictícia." }));
  assert.equal(anon.status, 302);
});

test("planos: contratar, trocar e cancelar sem preço, meio de pagamento ou nota fiscal", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const pub = await (await fetch(ctx.base + "/planos")).text();
  assert.match(pub, /aguardam decisão do Thiago/);
  assert.match(pub, /Contratar plano|entre/);
  assert.match(pub, /fictício/);
  for (const m of pub.matchAll(/R\$/g)) assert.match(pub.slice(m.index, m.index + 40), /fictício/, "preço sem marca de fictício");

  const jar = await loginDemo(ctx);
  await createWork(ctx, jar);
  let page = await (await request(ctx.base, jar, "/planos")).text();
  assert.match(page, /Conta e plano/);
  assert.match(page, /nenhum plano contratado/);
  assert.match(page, /Obras registradas/);
  assert.match(page, /Faturas/);
  assert.match(page, /Nenhuma fatura ainda/);
  for (const m of page.matchAll(/R\$/g)) assert.match(page.slice(m.index, m.index + 40), /fictício/, "preço sem marca de fictício");
  assertClean(page, "/planos");

  let r = await request(ctx.base, jar, "/planos/trocar", post({ plano: "opcao-2" }));
  assert.match(decodeURIComponent(r.headers.get("location")), /ainda não tem plano ativo/);
  r = await request(ctx.base, jar, "/planos/contratar", post({ plano: "opcao-1" }));
  assert.equal(r.status, 302);
  page = await (await request(ctx.base, jar, "/planos")).text();
  assert.match(page, /Plano Essencial \(fictício\)/);
  assert.match(page, /Contratação de plano/);
  r = await request(ctx.base, jar, "/planos/trocar", post({ plano: "opcao-2" }));
  assert.match(decodeURIComponent(r.headers.get("location")), /Plano trocado/);
  page = await (await request(ctx.base, jar, "/planos")).text();
  assert.match(page, /Troca de plano/);
  r = await request(ctx.base, jar, "/planos/cancelar", post({}));
  assert.match(decodeURIComponent(r.headers.get("location")), /Plano cancelado/);
  page = await (await request(ctx.base, jar, "/planos")).text();
  assert.match(page, /cancelado/);
  assert.match(page, /Cancelamento de plano/);
  assert.match(page, /Meio de pagamento fictício e simulado/);
  assert.match(page, /Cancelamento de plano/);
  const anon = await request(ctx.base, null, "/planos/contratar", post({ plano: "opcao-1" }));
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get("location"), /\/entrar/);
});

test("categorias unidas continuam só etiqueta", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  assert.deepEqual(CATEGORIES, ["Texto", "Imagem", "Áudio", "Vídeo", "Marca", "Software", "Música", "Moda", "Design", "Outro"]);
  const jar = await loginDemo(ctx);
  const form = await (await request(ctx.base, jar, "/obras/nova")).text();
  for (const c of CATEGORIES) assert.match(form, new RegExp("<option>" + c + "</option>"));
  for (const c of ["Música", "Moda", "Design"]) {
    const url = await createWork(ctx, jar, c);
    const html = await (await request(ctx.base, jar, url)).text();
    assert.match(html, new RegExp(c));
  }
  const bad = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra", category: "Categoria inexistente" }, textFile("o.txt", "x")),
  });
  assert.equal(bad.status, 400);
});

test("aviso do nome continua o atual, sem disclaimer longo nem INPI", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  assert.equal(DISCLAIMER, "O nome Proteção Intelectual é o nome da empresa e do serviço. Ele não significa, por si só, que um direito esteja reconhecido, nem substitui registro em órgão público.");
  const home = await (await fetch(ctx.base + "/")).text();
  assert.ok(home.includes(DISCLAIMER));
  assert.doesNotMatch(home, /INPI|Biblioteca Nacional/);
});

test("WhatsApp entra como canal, com identificação da AR Online e textos oficiais de entrega", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const workUrl = await createWork(ctx, jar);
  const contract = await request(ctx.base, jar, workUrl + "/contratos", {
    method: "POST",
    body: formWithFile({ title: "Contrato fictício", signer_name: "Parte Ficticia", signer_email: "parte@demonstracao.pi.local" }, pdfFile("c.pdf")),
  });
  const contractHtml = await (await request(ctx.base, jar, contract.headers.get("location"))).text();
  assert.match(contractHtml, /name="channel_whatsapp"/);
  assert.doesNotMatch(contractHtml, /channel_voz|channel_carta|>\s*Voz\s*<|>\s*Carta\s*</);

  const n = await sentNotification(ctx, jar, { channel_email: "1", channel_sms: "1", channel_whatsapp: "1" });
  assert.match(n.before, /AR Online/);
  assert.match(n.before, /Remetente: Proteção Intelectual/);
  assert.match(n.before, /Canal: E-mail, SMS, WhatsApp/);
  assert.doesNotMatch(n.before, /\/prova"/);
  for (const html of [n.after]) {
    assert.match(html, /<img class="ar-online-logo" src="\/ar-online-logo\.svg" alt="AR Online"/);
    assert.match(html, /Remetente: Proteção Intelectual/);
    assert.match(html, /Prova de envio e entrega \(link interno simulado\)/);
    assert.match(html, /Canal E-mail: Entregue ao servidor do destinatário/);
    assert.match(html, /Canal SMS: Entregue à operadora do destinatário/);
    assert.match(html, /Canal WhatsApp: Entregue no WhatsApp do destinatário/);
    assert.doesNotMatch(html, /Canal \w+: enviado/);
    assertClean(html, "notificação");
  }
  const stored = ctx.app.locals.db.prepare("SELECT channel FROM notification_channels nc JOIN notifications n ON n.id = nc.notification_id WHERE n.public_code = ?").all(n.code.slice(3)).map((r) => r.channel).sort();
  assert.deepEqual(stored, ["email", "sms", "whatsapp"]);

  const pub = await (await fetch(ctx.base + n.code)).text();
  assert.match(pub, /AR Online/);
  assert.match(pub, /Entregue no WhatsApp do destinatário/);
  assert.match(pub, /link interno simulado/);
  assertClean(pub, "pública");

  const report = await (await fetch(ctx.base + n.code + "/relatorio")).text();
  assert.match(report, /Relatório de evidências/);
  assert.match(report, /envio simulado pela AR Online/);
  assert.match(report, /Hora do envio simulado/);
  assert.match(report, /Carimbo do registro da obra/);
  assert.match(report, /AR Online/);
  assert.match(report, /Entregue ao servidor do destinatário/);
  assert.match(report, /Entregue à operadora do destinatário/);
  assert.match(report, /Entregue no WhatsApp do destinatário/);
  assert.doesNotMatch(report, /atestado pela plataforma|declarado pelo usuário|informado de fonte externa/i);
  assertClean(report, "relatório");

  const proof = await fetch(ctx.base + n.code + "/prova");
  assert.equal(proof.status, 200);
  const proofHtml = await proof.text();
  assert.match(proofHtml, /Link interno simulado/);
  assert.match(proofHtml, /formato real do link da prova da AR Online continua em aberto/);
  assert.match(proofHtml, /Entregue à operadora do destinatário/);
  assertClean(proofHtml, "prova");
  assert.equal((await fetch(ctx.base + "/n/codigo-inexistente/prova")).status, 404);
});

test("declaração do responsável depois do registro, com qualidade, coautores e convite opcional", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const workUrl = await createWork(ctx, jar);
  assert.match(workUrl, /^\/obras\/[^/]+$/);
  let html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /Declaração do responsável/);
  assert.match(html, /ainda não foi preenchida/);
  for (const q of ["Autor", "Cotitular", "Cessionário", "Representante"]) assert.match(html, new RegExp(q));
  assert.match(html, /A plataforma não verifica o que foi declarado/);
  assertClean(html, "obra");

  let r = await request(ctx.base, jar, workUrl + "/declaracao", post({ responsavel: "Clara Fictícia", qualidade: "outra" }));
  assert.match(decodeURIComponent(r.headers.get("location")), /Escolha a qualidade/);
  r = await request(ctx.base, jar, workUrl + "/declaracao", post({
    responsavel: "Clara Fictícia",
    qualidade: "cotitular",
    coautor_nome_1: "Davi Fictício",
    coautor_percentual_1: "40",
    coautor_nome_2: "Eva Fictícia",
    coautor_percentual_2: "60",
    convidar_coautores: "1",
  }));
  assert.equal(r.status, 302);
  html = await (await request(ctx.base, jar, workUrl)).text();
  assert.match(html, /Clara Fictícia/);
  assert.match(html, /Cotitular/);
  assert.match(html, /Davi Fictício/);
  assert.match(html, /40%/);
  assert.match(html, /Eva Fictícia/);
  assert.match(html, /Convite para os coautores confirmarem: registrado/);
  assertClean(html, "obra com declaração");

  r = await request(ctx.base, jar, workUrl + "/declaracao", post({ responsavel: "Clara Fictícia", qualidade: "autor", coautor_nome_1: "Davi Fictício", coautor_percentual_1: "140" }));
  assert.match(decodeURIComponent(r.headers.get("location")), /entre 0 e 100/);

  const other = cookieJar();
  await login(ctx.base, other, "paulo.ficticio@demonstracao.pi.local", "Demo-Paulo-2026", demoSecret(ctx.app, "paulo.ficticio@demonstracao.pi.local"));
  const denied = await request(ctx.base, other, workUrl + "/declaracao", post({ responsavel: "Outro", qualidade: "autor" }));
  assert.equal(denied.status, 404);
});

test("mais de uma empresa de contrato: ADV Sign pode ser opcional e a divisão ICP continua", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const integ = await (await request(ctx.base, jar, "/integracoes")).text();
  assert.match(integ, /Pode haver mais de uma empresa de contrato/);
  assert.match(integ, /ADV Sign pode ficar como opcional/);
  const workUrl = await createWork(ctx, jar);
  let novo = await (await request(ctx.base, jar, workUrl + "/contratos/novo")).text();
  assert.match(novo, /value="advsign"[^>]*checked/);

  await request(ctx.base, jar, "/integracoes/plurosign", post({ acao: "habilitar" }));
  await request(ctx.base, jar, "/integracoes/safeweb", post({ acao: "habilitar" }));
  await request(ctx.base, jar, "/integracoes/advsign", post({ acao: "desabilitar" }));
  novo = await (await request(ctx.base, jar, workUrl + "/contratos/novo")).text();
  assert.doesNotMatch(novo, /value="advsign"/);
  assert.match(novo, /value="plurosign"/);
  assert.match(novo, /value="safeweb"/);
  const blocked = await request(ctx.base, jar, workUrl + "/contratos", {
    method: "POST",
    body: formWithFile({ title: "Contrato", signer_name: "Rita", signer_email: "rita@demonstracao.pi.local", signature_provider: "advsign" }, pdfFile("c.pdf")),
  });
  assert.equal(blocked.status, 400);
  const created = await request(ctx.base, jar, workUrl + "/contratos", {
    method: "POST",
    body: formWithFile({ title: "Contrato PluroSign", signer_name: "Rita", signer_email: "rita@demonstracao.pi.local" }, pdfFile("c.pdf")),
  });
  assert.equal(created.status, 302);
  const html = await (await request(ctx.base, jar, created.headers.get("location"))).text();
  assert.match(html, /Plataforma de assinatura:<\/strong> PluroSign/);
  assert.match(html, /com certificado ICP-Brasil/);
});
