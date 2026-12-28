import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";

const SCHEMA = `
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  can_approve INTEGER NOT NULL DEFAULT 0,
  terms_accepted_at TEXT,
  disclaimer_accepted_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  pending_2fa INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT,
  ip TEXT,
  success INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS totp_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT,
  ip TEXT,
  success INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS works (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  file_kept INTEGER NOT NULL DEFAULT 1,
  file_decision_open INTEGER NOT NULL DEFAULT 1,
  FOREIGN KEY (tenant_id) REFERENCES tenants(id)
);

CREATE TABLE IF NOT EXISTS work_versions (
  id TEXT PRIMARY KEY,
  work_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  filename TEXT NOT NULL,
  mime TEXT,
  size INTEGER NOT NULL,
  sha256_client TEXT NOT NULL,
  sha256_server TEXT,
  hash_match INTEGER,
  storage_path TEXT,
  upload_check TEXT NOT NULL,
  virus_scan TEXT NOT NULL,
  registered_at TEXT NOT NULL,
  FOREIGN KEY (work_id) REFERENCES works(id)
);

CREATE TABLE IF NOT EXISTS timestamps (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  token_b64 TEXT,
  registered_at TEXT NOT NULL,
  stamped_at TEXT,
  serial TEXT,
  authority TEXT,
  chain_pem TEXT,
  status TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS timeline_events (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  work_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  actor_user_id TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (work_id, seq)
);

CREATE TABLE IF NOT EXISTS timeline_views (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  work_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  viewed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS treatment_chains (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  work_id TEXT NOT NULL,
  content TEXT NOT NULL,
  fact TEXT NOT NULL,
  started_outside INTEGER NOT NULL,
  registered_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contracts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  work_id TEXT NOT NULL,
  title TEXT NOT NULL,
  filename TEXT,
  sha256 TEXT,
  storage_path TEXT,
  status TEXT NOT NULL,
  envelope_id TEXT,
  external_ref TEXT,
  signed_sha256 TEXT,
  signed_path TEXT,
  signature_report_json TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contract_signers (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  event_id TEXT NOT NULL,
  received_at TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  UNIQUE (provider, event_id)
);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  contract_id TEXT NOT NULL,
  work_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  recipient_name TEXT NOT NULL,
  recipient_email TEXT NOT NULL,
  recipient_phone TEXT,
  channels TEXT NOT NULL,
  status TEXT NOT NULL,
  public_code TEXT UNIQUE,
  approved_by TEXT,
  approved_at TEXT,
  sent_at TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  send_idempotency_key TEXT UNIQUE
);

CREATE TABLE IF NOT EXISTS notification_channels (
  id TEXT PRIMARY KEY,
  notification_id TEXT NOT NULL,
  channel TEXT NOT NULL,
  status TEXT NOT NULL,
  provider_ref TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_reports (
  notification_id TEXT PRIMARY KEY,
  report_json TEXT NOT NULL,
  stored_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  tenant_id TEXT,
  actor_user_id TEXT,
  action TEXT NOT NULL,
  detail_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_state (
  name TEXT PRIMARY KEY,
  available INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  token_hash TEXT,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT,
  ip TEXT,
  created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS timeline_events_no_update
BEFORE UPDATE ON timeline_events
BEGIN
  SELECT RAISE(ABORT, 'linha do tempo so aceita acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS timeline_events_no_delete
BEFORE DELETE ON timeline_events
BEGIN
  SELECT RAISE(ABORT, 'linha do tempo so aceita acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS timeline_views_no_update
BEFORE UPDATE ON timeline_views
BEGIN
  SELECT RAISE(ABORT, 'trilha so aceita acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS timeline_views_no_delete
BEFORE DELETE ON timeline_views
BEGIN
  SELECT RAISE(ABORT, 'trilha so aceita acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'auditoria so aceita acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'auditoria so aceita acrescimo');
END;
CREATE TABLE IF NOT EXISTS work_access_log (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  work_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT,
  accessed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signature_integrations (
  tenant_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  connected_simulated INTEGER NOT NULL DEFAULT 0,
  custom_name TEXT,
  updated_by TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, provider)
);

CREATE TRIGGER IF NOT EXISTS work_access_log_no_update
BEFORE UPDATE ON work_access_log
BEGIN
  SELECT RAISE(ABORT, 'registro de acesso so aceita acrescimo');
END;

CREATE TRIGGER IF NOT EXISTS work_access_log_no_delete
BEFORE DELETE ON work_access_log
BEGIN
  SELECT RAISE(ABORT, 'registro de acesso so aceita acrescimo');
END;

CREATE TABLE IF NOT EXISTS work_declarations (
  work_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  responsible_name TEXT NOT NULL,
  quality TEXT NOT NULL,
  invite_coauthors INTEGER NOT NULL DEFAULT 0,
  declared_by TEXT NOT NULL,
  declared_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS work_declaration_coauthors (
  id TEXT PRIMARY KEY,
  work_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  percentage TEXT
);

CREATE TABLE IF NOT EXISTS support_tickets (
  id TEXT PRIMARY KEY,
  tenant_id TEXT,
  user_id TEXT,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_plans (
  tenant_id TEXT PRIMARY KEY,
  plan_key TEXT,
  status TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plan_events (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  action TEXT NOT NULL,
  plan_key TEXT,
  previous_plan_key TEXT,
  user_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coauthor_invites (
  id TEXT PRIMARY KEY,
  token TEXT NOT NULL UNIQUE,
  work_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  coauthor_name TEXT NOT NULL,
  percentage TEXT,
  status TEXT NOT NULL DEFAULT 'pendente',
  created_at TEXT NOT NULL,
  responded_at TEXT
);

`;

export function openDb(config) {
  fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
  fs.mkdirSync(config.uploadDir, { recursive: true });
  const db = new Database(config.dbPath);
  db.exec(SCHEMA);
  const insertProvider = db.prepare(
    "INSERT OR IGNORE INTO provider_state (name, available) VALUES (?, 1)",
  );
  for (const name of ["safeweb", "advsign", "aronline"]) insertProvider.run(name);
  migrate(db);
  return db;
}

function hasColumn(db, table, column) {
  return db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === column);
}

function migrate(db) {
  if (!hasColumn(db, "work_versions", "added_by")) db.exec("ALTER TABLE work_versions ADD COLUMN added_by TEXT");
  if (!hasColumn(db, "work_versions", "file_kept")) db.exec("ALTER TABLE work_versions ADD COLUMN file_kept INTEGER NOT NULL DEFAULT 1");
  if (!hasColumn(db, "work_versions", "item_note")) db.exec("ALTER TABLE work_versions ADD COLUMN item_note TEXT");
  if (!hasColumn(db, "contracts", "signature_provider")) db.exec("ALTER TABLE contracts ADD COLUMN signature_provider TEXT");
  if (!hasColumn(db, "tenant_plans", "payment_method")) db.exec("ALTER TABLE tenant_plans ADD COLUMN payment_method TEXT");
  if (!hasColumn(db, "plan_events", "invoice_number")) db.exec("ALTER TABLE plan_events ADD COLUMN invoice_number TEXT");
  if (!hasColumn(db, "plan_events", "amount_label")) db.exec("ALTER TABLE plan_events ADD COLUMN amount_label TEXT");
  if (!hasColumn(db, "plan_events", "payment_method")) db.exec("ALTER TABLE plan_events ADD COLUMN payment_method TEXT");
  if (!hasColumn(db, "support_tickets", "protocol")) db.exec("ALTER TABLE support_tickets ADD COLUMN protocol TEXT");
  db.exec("UPDATE work_versions SET added_by = (SELECT created_by FROM works WHERE works.id = work_versions.work_id) WHERE added_by IS NULL");
}

export function audit(db, { tenantId = null, actorUserId = null, action, detail = {} }) {
  db.prepare(
    `INSERT INTO audit_log (id, tenant_id, actor_user_id, action, detail_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(
    cryptoId(),
    tenantId,
    actorUserId,
    action,
    JSON.stringify(detail),
    new Date().toISOString(),
  );
}

function cryptoId() {
  return `aud_${Date.now().toString(16)}${Math.random().toString(16).slice(2)}`;
}
