import { chromium } from "playwright";
import fs from "node:fs";
const base = "http://127.0.0.1:3210";
const out = "/workspace/fabrica-pi/capturas-front";
const browser = await chromium.launch({ executablePath: "/home/box/.cache/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell" });
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const shot = async (name) => { await page.screenshot({ path: `${out}/${name}.png`, fullPage: true }); console.log(name); };

await page.goto(base + "/");
await shot("01-inicio-desktop");
await page.setViewportSize({ width: 390, height: 844 });
await shot("02-inicio-celular");
await page.setViewportSize({ width: 1280, height: 900 });

await page.goto(base + "/entrar");
await page.fill('input[name="email"]', "marina.exemplo@demonstracao.pi.local");
await page.fill('input[name="password"]', "Demo-Marina-2026");
await page.click('nav button[type="submit"], form button[type="submit"]');
await page.waitForLoadState();
if (page.url().includes("segundo-fator")) {
  const text = await page.textContent("body");
  const code = text.match(/Código atual da demonstração:\s*(\d{6})/)[1];
  await page.fill('input[name="code"]', code);
  await page.click('main button[type="submit"]');
  await page.waitForLoadState();
}
await shot("03-painel-desktop");

await page.goto(base + "/obras/nova");
await shot("04-registrar-desktop");
await page.setViewportSize({ width: 390, height: 844 });
await shot("05-registrar-celular");
await page.setViewportSize({ width: 1280, height: 900 });

await page.fill('input[name="title"]', "Caderno de poemas fictício");
await page.selectOption('select[name="category"]', "Texto");
fs.writeFileSync("/tmp/obra-ficticia.txt", "Obra fictícia para a captura da melhoria visual.\n");
await page.setInputFiles("#arquivo-obra", "/tmp/obra-ficticia.txt");
await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-obra").value));
await page.click('#form-obra button[type="submit"]');
await page.waitForURL(/\/obras\/obr_/);
const workUrl = page.url().split("#")[0].split("?")[0];

fs.writeFileSync("/tmp/obra-ficticia-revisada.txt", "Obra fictícia revisada, segundo item do cofre.\n");
await page.fill('input[name="note"]', "versão revisada");
await page.setInputFiles("#arquivo-cofre", "/tmp/obra-ficticia-revisada.txt");
await page.waitForFunction(() => /^[a-f0-9]{64}$/.test(document.getElementById("sha256-cofre").value));
await page.click('#form-cofre button[type="submit"]');
await page.waitForLoadState();
await page.goto(workUrl);
await shot("06-obra-cofre-desktop");
await page.setViewportSize({ width: 390, height: 844 });
await page.goto(workUrl);
await shot("07-obra-cofre-celular");
await page.locator(".menu-button").click();
await shot("08-menu-celular-aberto");
await page.locator(".menu-button").click();
await page.setViewportSize({ width: 1280, height: 900 });

await page.goto(workUrl + "/linha-do-tempo");
await shot("09-linha-do-tempo-desktop");
await page.setViewportSize({ width: 390, height: 844 });
await shot("10-linha-do-tempo-celular");
await page.setViewportSize({ width: 1280, height: 900 });

await page.goto(base + "/integracoes");
await shot("11-integracoes-desktop");
await page.setViewportSize({ width: 390, height: 844 });
await shot("12-integracoes-celular");
await page.setViewportSize({ width: 1280, height: 900 });

await page.goto(workUrl + "/contratos/novo");
await shot("13-novo-contrato-desktop");
await page.setViewportSize({ width: 390, height: 844 });
await page.goto(workUrl + "/contratos/novo");
await shot("14-novo-contrato-celular");
await page.setViewportSize({ width: 1280, height: 900 });
await page.goto(base + "/painel");
await page.setViewportSize({ width: 390, height: 844 });
await shot("15-painel-celular");
await browser.close();
