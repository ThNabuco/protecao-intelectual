import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

function requestedMode(value) {
  return String(value || "simulated").trim() === "real" ? "real" : "simulated";
}

function resolveIntegrationMode(requested, credentialsPresent) {
  const allowRealCalls = String(process.env.PI_ALLOW_REAL_CALLS || "").trim() === "1";
  return requestedMode(requested) === "real" && credentialsPresent && allowRealCalls ? "real" : "simulated";
}

function hasSafeWebCredentials() {
  return Boolean(process.env.SAFEWEB_API_URL?.trim() && process.env.SAFEWEB_API_KEY?.trim());
}

function hasAdvSignCredentials() {
  return Boolean(process.env.ADVSIGN_API_URL?.trim() && process.env.ADVSIGN_API_KEY?.trim());
}

function hasArOnlineCredentials() {
  return Boolean(process.env.ARONLINE_API_URL?.trim() && process.env.ARONLINE_API_KEY?.trim());
}

function readOrCreateSecret(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (fs.existsSync(filePath)) {
    return fs.readFileSync(filePath, "utf8").trim();
  }
  const value = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(filePath, value, { mode: 0o600 });
  return value;
}

export function loadConfig(overrides = {}) {
  const envName = (overrides.env || process.env.PI_ENV || "uso").trim();
  if (!["demo", "uso", "test", "production"].includes(envName)) {
    throw new Error("PI_ENV deve ser demo, uso, test ou production.");
  }

  const dataDir =
    overrides.dataDir ||
    process.env.PI_DATA_DIR ||
    path.join(ROOT, "data", envName);

  const secretsDir = path.join(dataDir, "secrets");
  const isProd = envName === "production";

  const sessionSecret =
    overrides.sessionSecret ||
    process.env.SESSION_SECRET ||
    (isProd ? "" : readOrCreateSecret(path.join(secretsDir, "session_secret")));
  const advsignWebhookSecret =
    overrides.advsignWebhookSecret ||
    process.env.ADVSIGN_WEBHOOK_SECRET ||
    (isProd ? "" : readOrCreateSecret(path.join(secretsDir, "advsign_webhook")));
  const aronlineWebhookSecret =
    overrides.aronlineWebhookSecret ||
    process.env.ARONLINE_WEBHOOK_SECRET ||
    (isProd ? "" : readOrCreateSecret(path.join(secretsDir, "aronline_webhook")));

  if (isProd && (!sessionSecret || !advsignWebhookSecret || !aronlineWebhookSecret)) {
    throw new Error("Produção exige SESSION_SECRET e os segredos de webhook no ambiente.");
  }

  return {
    root: ROOT,
    env: envName,
    isDemo: envName === "demo",
    isUso: envName === "uso",
    isTest: envName === "test",
    isProduction: isProd,
    showDemoShortcuts: envName === "demo",
    seedDemoAccounts: envName === "demo" || envName === "test",
    showCurrentTotp: envName === "demo" || envName === "test",
    port: Number(overrides.port || process.env.PORT || 3000),
    listenHost: isProd ? String(overrides.listenHost || process.env.HOST || "127.0.0.1") : "127.0.0.1",
    emailDeliveryEnabled: String(process.env.PI_EMAIL_DELIVERY || "").trim() === "1",
    dataDir,
    dbPath: path.join(dataDir, "pi.sqlite"),
    uploadDir: path.join(dataDir, "uploads"),
    pkiDir: path.join(dataDir, "pki"),
    backupDir: path.join(dataDir, "backups"),
    outboxDir: path.join(dataDir, "outbox"),
    recoveryMaxAttempts: 5,
    recoveryIpMaxAttempts: 50,
    recoveryWindowMs: 15 * 60 * 1000,
    recoveryTtlMs: 60 * 60 * 1000,
    sessionSecret,
    advsignWebhookSecret,
    aronlineWebhookSecret,
    sessionIdleMs: 30 * 60 * 1000,
    sessionMaxMs: 12 * 60 * 60 * 1000,
    loginMaxAttempts: 5,
    loginIpMaxAttempts: 50,
    loginWindowMs: 15 * 60 * 1000,
    totpMaxAttempts: 5,
    totpIpMaxAttempts: 50,
    totpWindowMs: 15 * 60 * 1000,
    publicPageMaxAttempts: 120,
    publicPageWindowMs: 15 * 60 * 1000,
    webhookMaxAgeSec: 5 * 60,
    maxUploadBytes: 15 * 1024 * 1024,
    integrations: {
      auth: process.env.AUTH_MODE || "local",
      timestamp: resolveIntegrationMode(overrides.timestampMode || process.env.SAFEWEB_MODE, hasSafeWebCredentials()),
      signature: resolveIntegrationMode(overrides.signatureMode || process.env.ADVSIGN_MODE, hasAdvSignCredentials()),
      notify: resolveIntegrationMode(overrides.notifyMode || process.env.ARONLINE_MODE, hasArOnlineCredentials()),
    },
    credentials: {
      safeweb: hasSafeWebCredentials(),
      advsign: hasAdvSignCredentials(),
      aronline: hasArOnlineCredentials(),
    },
  };
}
