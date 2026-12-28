import { chromium } from "playwright";
import fs from "node:fs";
const base = "http://127.0.0.1:3210";
const out = "/workspace/fabrica-pi/capturas";
const browser = await chromium.launch({ executablePath: "/home/box/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell" });
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const shot = async (name) => { await page.screenshot({ path: `${out}/${name}.png`, fullPage: true }); console.log(name, page.url()); };

await page.goto(base + "/");
await shot("01-inicio");

await page.goto(base + "/entrar");
await page.fill('input[name="email"]', "marina.exemplo@demonstracao.pi.local");
await page.fill('input[name="password"]', "Demo-Marina-2026");
await page.click('button[type="submit"]');
await page.waitForLoadState();
if (page.url().includes("segundo-fator")) {
  const text = await page.textContent("body");
  const code = text.match(/Código atual da demonstração:\s*(\d{6})/)[1];
  await page.fill('input[name="code"]', code);
  await page.click('button[type="submit"]');
  await page.waitForLoadState();
}
await shot("02-painel");

await page.goto(base + "/obras/nova");
await shot("03-registrar-obra");
await page.fill('input[name="title"]', "Caderno de poemas fictício");
await page.selectOption('select[name="category"]', "Texto");
fs.writeFileSync("/tmp/obra-ficticia.txt", "Obra fictícia para a captura da fábrica PI.\n");
await page.setInputFiles("#arquivo-obra", "/tmp/obra-ficticia.txt");
await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-obra").value));
await page.click('#form-obra button[type="submit"]');
await page.waitForURL(/\/obras\/obr_/);
const workUrl = page.url();

fs.writeFileSync("/tmp/obra-ficticia-revisada.txt", "Obra fictícia revisada, segundo item do cofre.\n");
await page.fill('input[name="note"]', "versão revisada");
await page.setInputFiles("#arquivo-cofre", "/tmp/obra-ficticia-revisada.txt");
await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-cofre").value));
await page.click('#form-cofre button[type="submit"]');
await page.waitForLoadState();
await page.goto(workUrl);
await shot("04-obra-cofre");
await page.locator(".stamp").first().screenshot({ path: `${out}/05-carimbo.png` });
console.log("05-carimbo");

await page.goto(workUrl + "/linha-do-tempo");
await shot("06-linha-do-tempo");

await page.goto(base + "/integracoes");
for (const p of ["docusign", "plurosign"]) {
  const btn = page.locator(`form[action="/integracoes/${p}"] button`, { hasText: "Integrar" });
  if (await btn.count()) { await btn.click(); await page.waitForLoadState(); await page.goto(base + "/integracoes"); }
}
await shot("07-integracoes");

await page.goto(workUrl + "/contratos/novo");
await page.fill('input[name="title"]', "Contrato de licença fictício");
fs.writeFileSync("/tmp/contrato-ficticio.pdf", "%PDF-1.4\ncontrato ficticio\n%%EOF\n");
await page.setInputFiles("#arquivo-contrato", "/tmp/contrato-ficticio.pdf");
await page.fill('input[name="signer_name"]', "Rita Fictícia");
await page.fill('input[name="signer_email"]', "rita.ficticia@demonstracao.pi.local");
await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-contrato").value));
await shot("08-novo-contrato-assinatura");
await page.check('input[name="signature_provider"][value="plurosign"]');
await page.click('#form-contrato button[type="submit"]');
await page.waitForURL(/\/contratos\/ctr_/);
await page.click('button:has-text("Enviar para assinatura simulada")');
await page.waitForLoadState();
await shot("09-contrato-assinatura");

await page.setViewportSize({ width: 390, height: 844 });
await page.goto(workUrl);
await shot("10-obra-cofre-celular");
await browser.close();
