import crypto from "node:crypto";

export function id(prefix = "") {
  return prefix + crypto.randomBytes(16).toString("hex");
}

export function publicCode() {
  return crypto.randomBytes(24).toString("base64url");
}

export function nowIso() {
  return new Date().toISOString();
}

export function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

export function sha256Text(text) {
  return sha256Hex(Buffer.from(String(text), "utf8"));
}
