import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { nowIso } from "./ids.js";

export async function createBackup(db, config, label = "") {
  fs.mkdirSync(config.backupDir, { recursive: true });
  const stamp = nowIso().replaceAll(":", "").replaceAll(".", "");
  const dest = path.join(config.backupDir, `${stamp}${label ? `-${label}` : ""}`);
  fs.mkdirSync(dest, { recursive: true });
  db.pragma("wal_checkpoint(TRUNCATE)");
  await db.backup(path.join(dest, "pi.sqlite"));
  copyDir(config.uploadDir, path.join(dest, "uploads"));
  copyDir(config.pkiDir, path.join(dest, "pki"));
  const secretsDir = path.join(config.dataDir, "secrets");
  if (fs.existsSync(secretsDir)) copyDir(secretsDir, path.join(dest, "secrets"));
  const files = listFiles(dest);
  const sha256 = {};
  for (const rel of files) sha256[rel] = hashFile(path.join(dest, rel));
  fs.writeFileSync(
    path.join(dest, "manifest.json"),
    JSON.stringify({ createdAt: nowIso(), env: config.env, files, sha256 }, null, 2),
  );
  return dest;
}

export function verifyBackup(backupPath) {
  const source = path.resolve(backupPath);
  const problems = [];
  const manifestPath = path.join(source, "manifest.json");
  if (!fs.existsSync(path.join(source, "pi.sqlite"))) {
    problems.push("A cópia não tem o banco pi.sqlite.");
  }
  if (!fs.existsSync(manifestPath)) {
    problems.push("A cópia não tem o manifesto manifest.json.");
    return { ok: false, problems };
  }
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  } catch {
    problems.push("O manifesto da cópia não pôde ser lido.");
    return { ok: false, problems };
  }
  const hashes = manifest && typeof manifest.sha256 === "object" && manifest.sha256 ? manifest.sha256 : null;
  if (!hashes || !Array.isArray(manifest.files)) {
    problems.push("O manifesto da cópia não tem o SHA-256 dos arquivos.");
    return { ok: false, problems };
  }
  if (!manifest.files.includes("pi.sqlite") || !hashes["pi.sqlite"]) {
    problems.push("O manifesto não registra o banco pi.sqlite.");
  }
  const listed = new Set();
  for (const rel of manifest.files) {
    if (typeof rel !== "string" || !safeRelative(rel)) {
      problems.push(`Caminho inválido no manifesto: ${String(rel)}`);
      continue;
    }
    listed.add(rel);
    const full = path.join(source, rel);
    const expected = hashes[rel];
    if (typeof expected !== "string" || !/^[a-f0-9]{64}$/.test(expected)) {
      problems.push(`Sem SHA-256 registrado para ${rel}.`);
      continue;
    }
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
      problems.push(`Arquivo faltando na cópia: ${rel}.`);
      continue;
    }
    if (hashFile(full) !== expected) {
      problems.push(`Arquivo alterado na cópia: ${rel}.`);
    }
  }
  for (const rel of listFiles(source)) {
    if (rel === "manifest.json") continue;
    if (!listed.has(rel)) problems.push(`Arquivo fora do manifesto: ${rel}.`);
  }
  return { ok: problems.length === 0, problems };
}

export function restoreBackup(config, backupPath) {
  const source = path.resolve(backupPath);
  const check = verifyBackup(source);
  if (!check.ok) {
    const error = new Error(`A cópia de segurança não passou na conferência e não foi restaurada. ${check.problems.join(" ")}`);
    error.code = "BACKUP_INVALID";
    error.problems = check.problems;
    throw error;
  }
  fs.mkdirSync(config.dataDir, { recursive: true });
  for (const suffix of ["", "-wal", "-shm"]) {
    const current = `${config.dbPath}${suffix}`;
    if (fs.existsSync(current)) fs.rmSync(current);
  }
  fs.copyFileSync(path.join(source, "pi.sqlite"), config.dbPath);
  replaceDir(path.join(source, "uploads"), config.uploadDir);
  replaceDir(path.join(source, "pki"), config.pkiDir);
  const secretsSource = path.join(source, "secrets");
  if (fs.existsSync(secretsSource)) {
    replaceDir(secretsSource, path.join(config.dataDir, "secrets"));
  }
  return { restoredFrom: source, restoredAt: nowIso(), verified: true };
}

function safeRelative(rel) {
  if (!rel || path.isAbsolute(rel) || rel.includes("\\") || rel.includes("\0")) return false;
  const parts = rel.split("/");
  return parts.every((part) => part && part !== "." && part !== "..");
}

function hashFile(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true });
  if (!fs.existsSync(from)) return;
  fs.cpSync(from, to, { recursive: true });
}

function replaceDir(from, to) {
  if (fs.existsSync(to)) fs.rmSync(to, { recursive: true, force: true });
  copyDir(from, to);
}

function listFiles(root) {
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out.push(path.relative(root, full).split(path.sep).join("/"));
    }
  };
  walk(root);
  return out.sort();
}
