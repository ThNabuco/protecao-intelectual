export function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function layout({ title, user, demo, uso, body, flash }) {
  const bar = demo
    ? `<div class="demo-bar">Demonstração com dados fictícios. Integrações simuladas. Nada é enviado a fornecedor real.</div>`
    : uso
      ? `<div class="demo-bar">Ambiente privado de uso. Integrações simuladas enquanto não houver credencial real.</div>`
      : "";
  return `<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${esc(title)} · Proteção Intelectual</title>
  <link rel="stylesheet" href="/app.css">
</head>
<body>
  <header class="top">
    <div class="top-inner">
      <a class="brand" href="${user ? "/painel" : "/"}"><span class="brand-mark" aria-hidden="true">PI</span> <span>Proteção Intelectual</span></a>
      <input type="checkbox" id="menu-toggle" class="menu-toggle" aria-label="Abrir menu">
      <label for="menu-toggle" class="menu-button" aria-hidden="true"><span></span><span></span><span></span></label>
      <nav aria-label="Principal">
        ${
          user
            ? `<a href="/painel">Painel</a><a href="/obras/nova">Registrar obra</a><a href="/integracoes">Integrações</a><a href="/planos">Planos</a><a href="/ajuda">Ajuda</a><a href="/conta">Conta</a><form method="post" action="/sair"><button type="submit">Sair</button></form>`
            : `<a href="/entrar">Entrar</a><a href="/cadastro" class="nav-cta">Criar conta</a><a href="/planos">Planos</a><a href="/ajuda">Ajuda</a>`
        }
      </nav>
    </div>
  </header>
  ${bar}
  <main>
    ${flash ? `<p class="flash">${esc(flash)}</p>` : ""}
    ${body}
  </main>
  <footer>
    <p>Proteção Intelectual. ${esc("O nome não substitui registro em órgão público.")} · <a href="/ajuda">Central de ajuda</a></p>
  </footer>
  <script src="/app.js"></script>
</body>
</html>`;
}
