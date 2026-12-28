const ALLOWED = {
  work: {
    extensions: [".pdf", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".txt", ".md", ".mp3", ".wav", ".mp4", ".docx", ".odt"],
    mimes: [
      "application/pdf",
      "image/png",
      "image/jpeg",
      "image/webp",
      "image/gif",
      "text/plain",
      "text/markdown",
      "audio/mpeg",
      "audio/wav",
      "audio/x-wav",
      "video/mp4",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      "application/vnd.oasis.opendocument.text",
      "application/octet-stream",
    ],
  },
  contract: {
    extensions: [".pdf", ".docx", ".odt", ".txt"],
    mimes: [
      "application/pdf",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      "application/vnd.oasis.opendocument.text",
      "text/plain",
      "application/octet-stream",
    ],
  },
};

const DANGEROUS_EXT = [
  ".exe", ".dll", ".bat", ".cmd", ".com", ".msi", ".scr", ".ps1", ".sh", ".bash",
  ".js", ".mjs", ".cjs", ".vbs", ".jar", ".php", ".html", ".htm", ".svg", ".hta",
  ".apk", ".iso", ".img",
];

export function inspectUpload(file, kind, maxBytes) {
  if (!file || !file.buffer) {
    return { ok: false, reason: "Envie um arquivo." };
  }
  if (file.size > maxBytes) {
    return { ok: false, reason: `O arquivo passa do limite de ${Math.round(maxBytes / (1024 * 1024))} MB.` };
  }
  const original = String(file.originalname || "arquivo");
  const lower = original.toLowerCase();
  const ext = extensionOf(lower);
  if (DANGEROUS_EXT.includes(ext) || hasDoubleDangerous(lower)) {
    return { ok: false, reason: "Este tipo de arquivo é recusado por segurança." };
  }
  const rules = ALLOWED[kind];
  if (!rules.extensions.includes(ext)) {
    return { ok: false, reason: "Tipo de arquivo não aceito nesta versão." };
  }
  if (file.mimetype && !rules.mimes.includes(file.mimetype)) {
    return { ok: false, reason: "Tipo de arquivo não aceito nesta versão." };
  }
  if (looksExecutable(file.buffer)) {
    return { ok: false, reason: "O conteúdo do arquivo foi recusado por segurança." };
  }
  if (!magicMatches(file.buffer, ext)) {
    return { ok: false, reason: "O conteúdo não confere com o tipo informado." };
  }
  return {
    ok: true,
    filename: sanitizeFilename(original),
    ext,
    virusScan: "pendente_antivirus_real",
    uploadCheck: "tipo_tamanho_conteudo",
  };
}

function extensionOf(name) {
  const idx = name.lastIndexOf(".");
  return idx >= 0 ? name.slice(idx) : "";
}

function hasDoubleDangerous(name) {
  return DANGEROUS_EXT.some((ext) => name.includes(`${ext}.`) || name.endsWith(ext));
}

function looksExecutable(buffer) {
  if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) return true;
  if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) return true;
  const head = buffer.subarray(0, 64).toString("utf8").toLowerCase();
  return head.startsWith("#!") || head.includes("<script");
}

function magicMatches(buffer, ext) {
  if ([".txt", ".md"].includes(ext)) return true;
  if (ext === ".pdf") return buffer.subarray(0, 4).toString() === "%PDF";
  if (ext === ".png") return buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  if (ext === ".jpg" || ext === ".jpeg") return buffer[0] === 0xff && buffer[1] === 0xd8;
  if (ext === ".gif") return buffer.subarray(0, 3).toString() === "GIF";
  if (ext === ".webp") return buffer.subarray(0, 4).toString() === "RIFF";
  if (ext === ".mp3") return buffer.subarray(0, 3).toString() === "ID3" || (buffer[0] === 0xff && (buffer[1] & 0xe0) === 0xe0);
  if (ext === ".wav") return buffer.subarray(0, 4).toString() === "RIFF";
  if (ext === ".mp4") return buffer.length > 8 && buffer.subarray(4, 8).toString() === "ftyp";
  if (ext === ".docx" || ext === ".odt") return buffer[0] === 0x50 && buffer[1] === 0x4b;
  return false;
}

function sanitizeFilename(name) {
  return name.replace(/[^a-zA-Z0-9._-]+/g, "_").slice(0, 120) || "arquivo";
}
