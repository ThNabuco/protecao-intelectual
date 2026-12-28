import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createApp } from "../src/app.js";
import { totpCode } from "../src/totp.js";
import { sha256Hex } from "../src/ids.js";

export async function startTestApp(env = "test") {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-test-"));
  const app = createApp({ env, dataDir, port: 0 });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const { port } = server.address();
  return {
    app,
    server,
    dataDir,
    base: `http://127.0.0.1:${port}`,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      app.locals.db.close();
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

export function cookieJar() {
  const cookies = new Map();
  return {
    store(response) {
      const raw = response.headers.getSetCookie?.() || [];
      for (const item of raw) {
        const [pair] = item.split(";");
        const idx = pair.indexOf("=");
        cookies.set(pair.slice(0, idx), pair.slice(idx + 1));
      }
    },
    header() {
      return [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
    },
  };
}

export async function request(base, jar, pathname, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (jar) headers.cookie = jar.header();
  const response = await fetch(base + pathname, { ...options, headers, redirect: "manual" });
  jar?.store(response);
  return response;
}

export async function login(base, jar, email, password, secret) {
  const body = new URLSearchParams({ email, password });
  const first = await request(base, jar, "/entrar", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  if (secret) {
    await request(base, jar, "/segundo-fator", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ code: totpCode(secret) }),
    });
  }
  return first;
}

export function demoSecret(app, email) {
  return app.locals.db.prepare("SELECT totp_secret FROM users WHERE email = ?").get(email).totp_secret;
}

export function textFile(name, content) {
  const buffer = Buffer.from(content, "utf8");
  return { name, buffer, hash: sha256Hex(buffer) };
}

export function pdfFile(name, content = "contrato ficticio") {
  const buffer = Buffer.from(`%PDF-1.4\n${content}\n%%EOF\n`, "utf8");
  return { name, buffer, hash: sha256Hex(buffer) };
}

export function formWithFile(fields, file) {
  const form = new FormData();
  for (const [key, value] of Object.entries(fields)) form.set(key, value);
  form.set("file", new Blob([file.buffer]), file.name);
  form.set("sha256_client", file.hash);
  return form;
}
