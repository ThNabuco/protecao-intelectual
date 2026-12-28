async function sha256File(file) {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bindHashForm(formId, fileId, hashId, previewId) {
  const form = document.getElementById(formId);
  if (!form) return;
  const fileInput = document.getElementById(fileId);
  const hashInput = document.getElementById(hashId);
  const preview = document.getElementById(previewId);
  fileInput?.addEventListener("change", async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    preview.textContent = "Calculando SHA-256 no navegador…";
    const hash = await sha256File(file);
    hashInput.value = hash;
    preview.textContent = hash;
  });
  form.addEventListener("submit", async (event) => {
    const file = fileInput.files?.[0];
    if (!file) return;
    if (!hashInput.value) {
      event.preventDefault();
      hashInput.value = await sha256File(file);
      form.submit();
    }
  });
}

bindHashForm("form-obra", "arquivo-obra", "sha256-obra", "hash-obra");
bindHashForm("form-contrato", "arquivo-contrato", "sha256-contrato", "hash-contrato");
bindHashForm("form-cofre", "arquivo-cofre", "sha256-cofre", "hash-cofre");
bindHashForm("form-conferir", "arquivo-conferir", "sha256-conferir", "hash-conferir");
bindHashForm("form-assinado-fora", "arquivo-assinado-fora", "sha256-assinado-fora", "hash-assinado-fora");

document.addEventListener("click", async (event) => {
  const button = event.target.closest?.(".copy-button");
  if (!button) return;
  const value = button.getAttribute("data-copy") || "";
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = "Copiado";
  } catch {
    button.textContent = "Selecione e copie";
  }
  setTimeout(() => { button.textContent = "Copiar"; }, 1800);
});

// ---- Rodada de front de 28/12 (tarde): só apresentação ----
(function () {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  // Seleção de arquivo com textos em português
  document.querySelectorAll('input[type="file"]').forEach((input) => {
    if (input.closest(".file-pick")) return;
    const wrap = document.createElement("div");
    wrap.className = "file-pick";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const btn = document.createElement("span");
    btn.className = "file-pick-btn";
    btn.setAttribute("aria-hidden", "true");
    btn.textContent = "Escolher arquivo";
    const name = document.createElement("span");
    name.className = "file-pick-name";
    name.setAttribute("aria-hidden", "true");
    wrap.append(btn, name);
    const sync = () => {
      const files = input.files ? [...input.files] : [];
      name.textContent = files.length ? files.map((f) => f.name).join(", ") : "Nenhum arquivo escolhido";
      wrap.classList.toggle("has-file", files.length > 0);
    };
    input.addEventListener("change", sync);
    input.form?.addEventListener("reset", () => setTimeout(sync));
    sync();
  });

  // Hashes SHA-256 agrupados de 8 em 8, para quebrar só entre grupos
  const groupHash = (el) => {
    if (el.dataset.grouped || el.children.length) return;
    const text = el.textContent.trim();
    if (!/^[a-f0-9]{64}$/.test(text)) return;
    el.dataset.grouped = "1";
    el.innerHTML = text.match(/.{8}/g).map((g) => '<span class="hg">' + g + "</span>").join(" ");
  };
  const groupAll = (root) => (root || document).querySelectorAll(".mono").forEach(groupHash);
  groupAll();
  document.querySelectorAll('[id^="hash-"]').forEach((p) => {
    p.classList.add("hash-preview");
    new MutationObserver(() => groupHash(p)).observe(p, { childList: true, characterData: true, subtree: true });
  });

  // Contas fictícias: código do segundo fator inteiro, em destaque
  document.querySelectorAll(".demo-accounts p").forEach((p) => {
    const label = "Código atual do segundo fator:";
    if (!p.textContent.includes(label)) return;
    const code = p.querySelector(".mono");
    if (!code) return;
    p.classList.add("demo-code");
    const span = document.createElement("span");
    span.className = "demo-code-label";
    span.textContent = label;
    p.replaceChildren(span, code);
  });

  // Menu: página atual marcada
  const path = location.pathname;
  document.querySelectorAll('nav[aria-label="Principal"] a').forEach((a) => {
    const href = a.getAttribute("href");
    if (href === path || (href === "/painel" && path.startsWith("/obras")) || (href === "/obras/nova" && path === "/obras/nova" )) {
      if (href === "/painel" && path === "/obras/nova") return;
      a.setAttribute("aria-current", "page");
    }
  });

  // Títulos com " · ": parte antes vira rótulo, parte depois vira título
  document.querySelectorAll("main h1").forEach((h) => {
    if (h.children.length) return;
    const text = h.textContent;
    const i = text.indexOf(" · ");
    if (i <= 0) return;
    h.classList.add("title-split");
    h.innerHTML = '<span class="title-kicker">' + esc(text.slice(0, i)) + '</span><span class="title-sep"> · </span><span class="title-main">' + esc(text.slice(i + 3)) + "</span>";
  });

  // Linha do tempo: trilha visual e hashes alinhados
  const events = [...document.querySelectorAll("main > article.card")].filter((a) => /^Evento \d+/.test(a.querySelector(".pill")?.textContent || ""));
  if (events.length) {
    const trail = document.createElement("div");
    trail.className = "timeline";
    events[0].parentNode.insertBefore(trail, events[0]);
    events.forEach((article) => {
      trail.appendChild(article);
      const first = article.querySelector(":scope > p");
      const pill = first?.querySelector(".pill");
      if (first && pill) {
        const name = document.createElement("span");
        name.className = "event-name";
        name.textContent = first.textContent.replace(pill.textContent, "").trim();
        first.classList.add("event-head");
        first.replaceChildren(pill, name);
      }
      const hashPs = [...article.querySelectorAll(":scope > p")].filter((p) => /^Hash do evento/.test(p.textContent.trim()));
      if (hashPs.length) {
        const box = document.createElement("div");
        box.className = "event-hashes";
        hashPs[0].parentNode.insertBefore(box, hashPs[0]);
        hashPs.forEach((p) => {
          const code = p.querySelector(".mono");
          const label = p.textContent.split(":")[0].trim();
          const row = document.createElement("div");
          const lab = document.createElement("span");
          lab.className = "hash-label";
          lab.textContent = label;
          row.append(lab, code || document.createTextNode(""));
          box.appendChild(row);
          p.remove();
        });
      }
    });
  }

  // Painel: resumo visual a partir da lista de obras já mostrada
  if (path === "/painel") {
    const cards = [...document.querySelectorAll("main > section.card")];
    const hero = cards[0];
    const list = cards[1];
    if (hero && list && /^Olá,/.test(hero.querySelector("h1")?.textContent || "")) {
      hero.classList.add("dash-hero");
      const rows = [...list.querySelectorAll("tbody tr")];
      const cats = new Map();
      rows.forEach((r) => {
        const c = r.querySelector(".pill")?.textContent.trim();
        if (c) cats.set(c, (cats.get(c) || 0) + 1);
      });
      const latest = rows[0]?.querySelector('[data-label="Quando"]')?.textContent.trim() || "";
      const stats = document.createElement("div");
      stats.className = "dash-stats";
      stats.setAttribute("aria-label", "Resumo das obras");
      const catText = [...cats.entries()].map(([c, n]) => (cats.size > 1 ? c + " (" + n + ")" : c)).join(", ");
      stats.innerHTML =
        '<div class="dash-stat"><span class="k">Obras registradas</span><span class="v">' + rows.length + '</span><span class="s">' + (rows.length === 1 ? "obra nesta conta" : "obras nesta conta") + "</span></div>" +
        '<div class="dash-stat"><span class="k">Categorias</span><span class="v">' + cats.size + '</span><span class="s">' + esc(catText || "nenhuma ainda") + "</span></div>" +
        '<div class="dash-stat"><span class="k">Último registro</span><span class="v small">' + esc(latest.replace(" (horário de Brasília)", "") || "—") + '</span><span class="s">' + (latest ? "horário de Brasília" : "nenhuma obra ainda") + "</span></div>";
      list.parentNode.insertBefore(stats, list);
      const h2 = list.querySelector("h2");
      if (h2 && rows.length) {
        const head = document.createElement("div");
        head.className = "section-head";
        h2.parentNode.insertBefore(head, h2);
        head.appendChild(h2);
        const pill = document.createElement("span");
        pill.className = "pill count-pill";
        pill.textContent = rows.length + (rows.length === 1 ? " obra" : " obras");
        head.appendChild(pill);
      }
      list.querySelector("table.stack")?.classList.add("works-table");
    }
  }

  // Integrações: grade própria para alinhar cartões e botões
  document.querySelectorAll("main > .grid.two").forEach((g) => {
    if (g.querySelector(":scope > .integration")) g.classList.add("integrations");
  });
})();

// Datas "(horário de Brasília)" não quebram no meio
(function () {
  const walker = document.createTreeWalker(document.querySelector("main") || document.body, NodeFilter.SHOW_TEXT);
  const targets = [];
  while (walker.nextNode()) {
    const n = walker.currentNode;
    if (n.nodeValue.includes("(horário de Brasília)") && !n.parentElement.closest(".mono, script, style")) targets.push(n);
  }
  targets.forEach((n) => {
    const frag = document.createDocumentFragment();
    const parts = n.nodeValue.split("(horário de Brasília)");
    parts.forEach((part, i) => {
      if (i) {
        const s = document.createElement("span");
        s.className = "nowrap-date";
        s.textContent = "(horário de Brasília)";
        frag.appendChild(s);
      }
      if (part) frag.appendChild(document.createTextNode(part));
    });
    n.parentNode.replaceChild(frag, n);
  });
})();

// Contas fictícias: tira o "·" solto antes do e-mail (o nome ficou em linha própria)
document.querySelectorAll(".demo-accounts p:first-child").forEach((p) => {
  p.childNodes.forEach((n) => {
    if (n.nodeType === Node.TEXT_NODE && /^\s*·\s*/.test(n.nodeValue)) n.nodeValue = n.nodeValue.replace(/^\s*·\s*/, "");
  });
});
