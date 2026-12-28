// Teste de tela com o Playwright já instalado. Sobe um servidor próprio em porta livre,
// com dados temporários, e percorre o fluxo do cliente e as decisões de 28/12,
// no computador (1280 px) e no celular (390 px). Não usa o servidor da demonstração.
// PI_ENV=demo (padrão) entra com a conta fictícia; PI_ENV=uso cria uma conta nova pela tela.
import { chromium } from "playwright";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { totpCode } from "../src/totp.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ENV = (process.env.PI_ENV || "demo").trim() === "uso" ? "uso" : "demo";
const CHROME = "/home/box/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell";
const FORBIDDEN = ["validade jurídica", "laudo", "inviolável", "autoria", "titularidade", "primeiro registro", "garante", "stj validou", "dossiê", "cartório", "fé pública", "blindada", "bry"];

let passed = 0;
const failures = [];
function check(ok, label) {
  if (ok) { passed += 1; console.log(`  ok  ${label}`); }
  else { failures.push(label); console.log(`  FALHOU  ${label}`); }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
    srv.on("error", reject);
  });
}

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

async function main() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-ui-"));
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const server = spawn(process.execPath, ["src/index.js"], {
    cwd: ROOT,
    env: { ...process.env, PI_ENV: ENV, PI_DATA_DIR: dataDir, PORT: String(port) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let serverLog = "";
  server.stdout.on("data", (d) => { serverLog += d; });
  server.stderr.on("data", (d) => { serverLog += d; });
  for (let i = 0; i < 100; i += 1) {
    try { await fetch(base + "/"); break; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }

  const browser = await chromium.launch(fs.existsSync(CHROME) ? { executablePath: CHROME } : {});
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-ui-files-"));
  const file = (name, content) => { const p = path.join(tmp, name); fs.writeFileSync(p, content); return p; };

  try {
    for (const [label, viewport] of [["computador", { width: 1280, height: 900 }], ["celular", { width: 390, height: 844 }]]) {
      console.log(`\n[${ENV}] ${label} ${viewport.width}px`);
      const context = await browser.newContext({ viewport });
      const page = await context.newPage();
      const errors = [];
      page.on("pageerror", (e) => errors.push(String(e)));
      const body = async () => (await page.textContent("body")) || "";
      const noSideScroll = async (where) => {
        const wide = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
        check(!wide, `${where}: sem rolagem lateral`);
      };
      const noForbidden = async (where) => {
        const text = (await body()).toLowerCase();
        const hit = FORBIDDEN.filter((w) => text.includes(w));
        check(hit.length === 0, `${where}: sem textos proibidos${hit.length ? " (" + hit.join(", ") + ")" : ""}`);
      };
      const suffix = `${label}-${Date.now()}`;

      // Entrada com segundo fator
      if (ENV === "demo") {
        await page.goto(base + "/entrar");
        await page.fill('input[name="email"]', "marina.exemplo@demonstracao.pi.local");
        await page.fill('input[name="password"]', "Demo-Marina-2026");
        await page.click('main button[type="submit"]');
        await page.waitForLoadState();
        if (page.url().includes("segundo-fator")) {
          const code = (await body()).match(/Código atual da demonstração:\s*(\d{6})/)[1];
          await page.fill('input[name="code"]', code);
          await page.click('main button[type="submit"]');
          await page.waitForLoadState();
        }
      } else {
        await page.goto(base + "/cadastro");
        await page.fill('input[name="name"]', `Conta fictícia ${suffix}`);
        await page.fill('input[name="email"]', `conta-${suffix}@exemplo.pi.local`);
        await page.fill('input[name="password"]', "Senha-Ficticia-2026");
        await page.check('input[name="terms"]');
        await page.check('input[name="disclaimer"]');
        await page.click('main button[type="submit"]');
        await page.waitForLoadState();
        const secret = (await page.textContent("text=Segredo para o aplicativo autenticador")).match(/:\s*([A-Z2-7]+)/)[1];
        await page.fill('input[name="code"]', totpCode(secret));
        await page.click('main button[type="submit"]');
        await page.waitForLoadState();
      }
      check(page.url().includes("/painel"), "entrada com segundo fator leva ao painel");
      await noSideScroll("painel");

      // Registrar obra só com o hash
      await page.goto(base + "/obras/nova");
      await page.fill('input[name="title"]', `Obra fictícia ${suffix}`);
      await page.selectOption('select[name="category"]', "Texto");
      await page.check('input[name="guarda"][value="hash"]');
      await page.setInputFiles("#arquivo-obra", file("so-hash.txt", `Obra fictícia só com hash ${suffix}\n`));
      await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-obra").value));
      await page.click('#form-obra button[type="submit"]');
      await page.waitForURL(/\/obras\/obr_/);
      const workUrl = page.url().split("#")[0].split("?")[0];
      const head = async () => (await page.textContent(".work-head-top")) || "";
      check((await head()).includes("só o hash registrado"), "obra só com hash: cabeçalho diz 'só o hash registrado'");
      check((await body()).includes("Carimbo ICP-Brasil"), "obra: mostra Carimbo ICP-Brasil");
      await noSideScroll("obra");
      await noForbidden("obra");

      // Item novo no cofre: o cabeçalho passa a refletir o cofre
      await page.setInputFiles("#arquivo-cofre", file("original.txt", `Arquivo original fictício ${suffix}\n`));
      await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-cofre").value));
      await page.click('#form-cofre button[type="submit"]');
      await page.waitForLoadState();
      await page.goto(workUrl);
      check((await head()).includes("Arquivo original guardado no cofre"), "depois do item no cofre: cabeçalho diz 'Arquivo original guardado no cofre'");
      check(!(await head()).includes("só o hash registrado"), "depois do item no cofre: cabeçalho não diz mais 'só o hash registrado'");
      check((await body()).includes("Quem acessou esta obra"), "obra: registro de quem acessou");

      // Conferência
      await page.goto(workUrl + "/conferir");
      await page.setInputFiles("#arquivo-conferir", path.join(tmp, "original.txt"));
      await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-conferir").value));
      await page.click('#form-conferir button[type="submit"]');
      await page.waitForLoadState();
      check(/confere/.test(await body()), "conferência do arquivo do cofre");

      // Integrações: habilitar DocuSign (simulado)
      await page.goto(base + "/integracoes");
      const integ = await body();
      for (const name of ["ADV Sign", "PluroSign", "SafeWeb", "DocuSign"]) check(integ.includes(name), `integrações: mostra ${name}`);
      await noSideScroll("integrações");
      await noForbidden("integrações");
      const docForm = page.locator('form[action="/integracoes/docusign"]:has(input[value="habilitar"])');
      if (await docForm.count()) {
        await docForm.locator("button").click();
        await page.waitForLoadState();
      }

      // Contrato na DocuSign: sem classificação de certificado e recebendo o arquivo assinado fora
      await page.goto(workUrl + "/contratos/novo");
      check((await page.locator('input[name="signature_provider"][value="docusign"]').count()) === 1, "novo contrato: DocuSign disponível depois de habilitar");
      await page.fill('input[name="title"]', `Contrato fictício ${suffix}`);
      await page.setInputFiles("#arquivo-contrato", file("contrato.pdf", `%PDF-1.4\ncontrato ficticio ${suffix}\n%%EOF\n`));
      await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-contrato").value));
      await page.fill('input[name="signer_name"]', "Rita Ficticia");
      await page.fill('input[name="signer_email"]', "rita@demonstracao.pi.local");
      await page.check('input[name="signature_provider"][value="docusign"]');
      await page.click('#form-contrato button[type="submit"]');
      await page.waitForURL(/\/contratos\/ctr_/);
      const contractUrl = page.url().split("?")[0];
      let c = await body();
      check(/Plataforma de assinatura:\s*DocuSign/.test(c), "contrato: plataforma DocuSign");
      check(!c.includes("sem certificado ICP-Brasil") && !c.includes("Sem certificado ICP-Brasil"), "contrato DocuSign: sem a etiqueta 'sem certificado ICP-Brasil'");
      check(c.includes("Receber contrato assinado fora"), "contrato DocuSign: oferece receber o arquivo assinado fora");
      await noSideScroll("contrato");
      await noForbidden("contrato");
      const signedPath = file("contrato-assinado.pdf", `%PDF-1.4\ncontrato ficticio ${suffix} assinado fora\n%%EOF\n`);
      const signedHash = sha256(fs.readFileSync(signedPath));
      await page.setInputFiles("#arquivo-assinado-fora", signedPath);
      await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-assinado-fora").value));
      await page.click('#form-assinado-fora button[type="submit"]');
      await page.waitForLoadState();
      await page.goto(contractUrl);
      c = (await body()).replace(/\s+/g, "");
      check(c.includes("arquivoassinadoforarecebido(DocuSign)"), "contrato DocuSign: arquivo assinado fora recebido");
      check(c.includes(signedHash), "contrato DocuSign: SHA-256 do arquivo recebido guardado");

      // Notificação: preparar, aprovar e enviar (simulado)
      await page.fill('input[name="subject"]', `Aviso fictício ${suffix}`);
      await page.fill('textarea[name="body"]', "Texto fictício da notificação.");
      await page.fill('input[name="recipient_name"]', "Rita Ficticia");
      await page.fill('input[name="recipient_email"]', "rita@demonstracao.pi.local");
      await page.click('form[action$="/notificacoes"] button[type="submit"]');
      await page.waitForURL(/\/notificacoes\/ntf_/);
      await page.click('button:has-text("Aprovar e enviar")');
      await page.waitForLoadState();
      const n = await body();
      check(n.includes("enviada na simulação"), "notificação enviada na simulação");
      const reportHref = await page.getAttribute('a[href$="/relatorio"]', "href");

      // Relatório público: hora no horário de Brasília
      await page.goto(base + reportHref);
      const r = await body();
      const line = r.match(/Hora do envio simulado:\s*([^\n]*)/)?.[1] || "";
      check(/\d{2}\/\d{2}\/\d{4},? \d{2}:\d{2} \(horário de Brasília\)/.test(line), `relatório público: hora do envio no horário de Brasília (${line.trim()})`);
      check(!/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(r), "relatório público: sem hora em UTC");
      await noForbidden("relatório público");

      // Linha do tempo: eventos com Carimbo ICP-Brasil
      await page.goto(workUrl + "/linha-do-tempo");
      const events = page.locator("main article.card").filter({ hasText: /^\s*Evento \d+/ });
      const count = await events.count();
      let stamped = 0;
      const names = [];
      for (let i = 0; i < count; i += 1) {
        const text = (await events.nth(i).textContent()) || "";
        names.push(text.replace(/\s+/g, " ").trim().slice(0, 60));
        if (text.includes("Carimbo ICP-Brasil") && !text.includes("ainda não pedido")) stamped += 1;
      }
      check(count >= 5, `linha do tempo: ${count} eventos`);
      check(count > 0 && stamped === count, `linha do tempo: todos os eventos com Carimbo ICP-Brasil (${stamped}/${count})`);
      const tl = await body();
      for (const label2 of ["Contrato ligado à obra", "Contrato assinado fora recebido", "Notificação preparada", "Notificação enviada na simulação", "Item adicionado ao cofre"]) {
        check(tl.includes(label2), `linha do tempo: evento '${label2}'`);
      }
      await noSideScroll("linha do tempo");
      await noForbidden("linha do tempo");
      check(errors.length === 0, `sem erros de JavaScript na tela${errors.length ? ": " + errors.join(" | ") : ""}`);
      await context.close();
    }
  } finally {
    await browser.close();
    server.kill("SIGTERM");
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log(`\n${passed} verificações passaram, ${failures.length} falharam (${ENV}).`);
  if (failures.length) {
    if (serverLog.trim()) console.log(serverLog.trim());
    process.exitCode = 1;
  }
}

main().catch((error) => { console.error(error); process.exit(1); });
