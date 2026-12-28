import fs from "node:fs";
import path from "node:path";
import { hashPassword, randomToken } from "./crypto.js";
import { id, nowIso, sha256Text } from "./ids.js";
import { audit } from "./db.js";

export function requestPasswordReset(db, config, { email, ip }) {
  const cleanEmail = String(email || "").trim().toLowerCase();
  const now = nowIso();
  if (tooManyRecovery(db, cleanEmail, ip, config)) {
    return { limited: true };
  }
  db.prepare(
    "INSERT INTO recovery_attempts (email, ip, created_at) VALUES (?, ?, ?)",
  ).run(cleanEmail, ip || "local", now);

  const user = db.prepare("SELECT id, tenant_id, email FROM users WHERE email = ?").get(cleanEmail);
  const requestId = id("rcv_");
  db.prepare(
    `INSERT INTO password_resets (id, user_id, token_hash, expires_at, used_at, created_at)
     VALUES (?, ?, NULL, ?, NULL, ?)`,
  ).run(requestId, user?.id || null, new Date(Date.now() + config.recoveryTtlMs).toISOString(), now);

  writeOutbox(config, {
    requestId,
    createdAt: now,
    delivery: "aguardando_envio_de_email",
  });

  if (user) {
    audit(db, {
      tenantId: user.tenant_id,
      actorUserId: user.id,
      action: "recuperacao_pedida",
      detail: { requestId, delivery: "aguardando_envio_de_email" },
    });
  }
  return { limited: false, recorded: true, requestId };
}

export function issueResetTokenForDelivery(db, config, requestId) {
  if (!config.emailDeliveryEnabled) {
    throw new Error("O envio de e-mail ainda não está ligado.");
  }
  const row = db.prepare("SELECT * FROM password_resets WHERE id = ?").get(requestId);
  if (!row?.user_id) return null;
  const token = randomToken();
  db.prepare("UPDATE password_resets SET token_hash = ? WHERE id = ?").run(sha256Text(token), requestId);
  return token;
}

export function findValidReset(db, token) {
  if (!token) return null;
  const row = db
    .prepare("SELECT * FROM password_resets WHERE token_hash = ? AND used_at IS NULL")
    .get(sha256Text(token));
  if (!row || !row.user_id) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) return null;
  return row;
}

export function completePasswordReset(db, { token, password }) {
  const row = findValidReset(db, token);
  if (!row) return { ok: false };
  if (String(password || "").length < 10) return { ok: false, reason: "senha_curta" };
  db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hashPassword(password), row.user_id);
  db.prepare("UPDATE password_resets SET used_at = ? WHERE id = ?").run(nowIso(), row.id);
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(row.user_id);
  const user = db.prepare("SELECT tenant_id FROM users WHERE id = ?").get(row.user_id);
  audit(db, {
    tenantId: user?.tenant_id || null,
    actorUserId: row.user_id,
    action: "senha_redefinida",
    detail: { requestId: row.id },
  });
  return { ok: true };
}

export function readOutbox(config) {
  const file = path.join(config.outboxDir, "password-resets.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

export function sanitizeOutbox(config) {
  if (fs.existsSync(config.outboxDir)) fs.chmodSync(config.outboxDir, 0o700);
  const file = path.join(config.outboxDir, "password-resets.jsonl");
  if (!fs.existsSync(file)) return;
  const cleaned = readOutbox(config).map((row) => ({
    requestId: row.requestId,
    createdAt: row.createdAt,
    delivery: row.delivery || "aguardando_envio_de_email",
  }));
  fs.writeFileSync(file, cleaned.map((row) => JSON.stringify(row)).join("\n") + (cleaned.length ? "\n" : ""), {
    mode: 0o600,
  });
  fs.chmodSync(file, 0o600);
  fs.chmodSync(config.outboxDir, 0o700);
}

function writeOutbox(config, payload) {
  fs.mkdirSync(config.outboxDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(config.outboxDir, 0o700);
  const file = path.join(config.outboxDir, "password-resets.jsonl");
  fs.appendFileSync(file, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
  fs.chmodSync(file, 0o600);
}

function tooManyRecovery(db, email, ip, config) {
  const since = new Date(Date.now() - config.recoveryWindowMs).toISOString();
  const byEmail = db
    .prepare("SELECT COUNT(*) AS n FROM recovery_attempts WHERE created_at >= ? AND email = ?")
    .get(since, email);
  const byIp = db
    .prepare("SELECT COUNT(*) AS n FROM recovery_attempts WHERE created_at >= ? AND ip = ?")
    .get(since, ip || "local");
  return byEmail.n >= config.recoveryMaxAttempts || byIp.n >= config.recoveryIpMaxAttempts;
}
