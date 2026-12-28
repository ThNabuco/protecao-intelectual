import test from "node:test";
import assert from "node:assert/strict";
import { startTestApp, cookieJar, request, login, demoSecret, textFile, pdfFile, formWithFile } from "./helpers.js";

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

const count = (html, needle) => html.split(needle).length - 1;

test("página da prova mostra a identificação da AR Online uma vez só; as outras telas continuam como antes", async (t) => {
  const ctx = await startTestApp();
  t.after(() => ctx.close());
  const jar = await loginDemo(ctx);
  const created = await request(ctx.base, jar, "/obras", {
    method: "POST",
    body: formWithFile({ title: "Obra fictícia da prova", category: "Música" }, textFile("obra.txt", "Obra ficticia.")),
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
    channel_email: "1", channel_sms: "1", channel_whatsapp: "1",
  }));
  const noticeUrl = notice.headers.get("location");
  await request(ctx.base, jar, noticeUrl + "/aprovar", { method: "POST" });
  const detail = await (await request(ctx.base, jar, noticeUrl)).text();
  const code = detail.match(/href="(\/n\/[^"\/]+)"/)[1];

  const proofRes = await fetch(ctx.base + code + "/prova");
  assert.equal(proofRes.status, 200);
  const proof = await proofRes.text();
  assert.equal(count(proof, 'class="ar-online-logo"'), 1, "logo repetida na prova");
  assert.equal(count(proof, "formato real do link da prova da AR Online continua em aberto"), 1, "nota do link repetida na prova");
  assert.equal(count(proof, "Endereço em formato fictício"), 1, "endereço fictício repetido na prova");
  assert.equal(count(proof, "Remetente: Proteção Intelectual"), 1, "remetente repetido na prova");
  assert.equal(count(proof, 'href="' + code + '/prova"'), 0, "a prova não deve apontar para si mesma");
  assert.match(proof, /Não é o formato real da AR Online/);
  assert.match(proof, /Canal: E-mail, SMS, WhatsApp/);
  assert.match(proof, /Canal E-mail: Entregue ao servidor do destinatário/);
  assert.match(proof, /Canal SMS: Entregue à operadora do destinatário/);
  assert.match(proof, /Canal WhatsApp: Entregue no WhatsApp do destinatário/);

  for (const [where, html] of [
    ["notificação", detail],
    ["pública", await (await fetch(ctx.base + code)).text()],
    ["relatório", await (await fetch(ctx.base + code + "/relatorio")).text()],
  ]) {
    assert.equal(count(html, 'class="ar-online-logo"'), 1, where + ": logo");
    assert.match(html, /envio simulado/, where);
    assert.match(html, /Envio e entrega pela AR Online, simulados nesta versão\./, where);
    assert.match(html, /Canal: E-mail, SMS, WhatsApp/, where);
    assert.match(html, new RegExp('href="' + code + '/prova">Prova de envio e entrega \\(link interno simulado\\)'), where);
    assert.equal(count(html, "formato real do link da prova da AR Online continua em aberto"), 1, where + ": nota do link");
    assert.equal(count(html, "Endereço em formato fictício"), 1, where + ": endereço fictício");
    assert.match(html, /Não é o formato real da AR Online/, where);
    assert.match(html, /Canal E-mail: Entregue ao servidor do destinatário/, where);
    assert.match(html, /Canal SMS: Entregue à operadora do destinatário/, where);
    assert.match(html, /Canal WhatsApp: Entregue no WhatsApp do destinatário/, where);
  }
});
