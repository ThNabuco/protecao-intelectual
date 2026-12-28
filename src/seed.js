import { hashPassword } from "./crypto.js";
import { generateTotpSecret } from "./totp.js";
import { id, nowIso } from "./ids.js";

export const DEMO_ACCOUNTS = [
  {
    key: "marina",
    tenantName: "Ateliê Horizonte Fictício",
    name: "Marina Exemplo",
    email: "marina.exemplo@demonstracao.pi.local",
    password: "Demo-Marina-2026",
    role: "owner",
    canApprove: 1,
  },
  {
    key: "paulo",
    tenantName: "Estúdio Norte Fictício",
    name: "Paulo Fictício",
    email: "paulo.ficticio@demonstracao.pi.local",
    password: "Demo-Paulo-2026",
    role: "owner",
    canApprove: 1,
  },
  {
    key: "admin",
    tenantName: "Proteção Intelectual Demonstração",
    name: "Administrador Demonstração",
    email: "admin.demo@demonstracao.pi.local",
    password: "Demo-Admin-2026",
    role: "admin",
    canApprove: 1,
  },
];

export function seedDemo(db) {
  const existing = db.prepare("SELECT COUNT(*) AS n FROM users").get().n;
  if (existing > 0) return listDemoSecrets(db);

  const insertTenant = db.prepare("INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)");
  const insertUser = db.prepare(
    `INSERT INTO users
      (id, tenant_id, email, name, password_hash, role, totp_secret, totp_enabled, can_approve, terms_accepted_at, disclaimer_accepted_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
  );

  const created = [];
  for (const account of DEMO_ACCOUNTS) {
    const tenantId = id("ten_");
    const userId = id("usr_");
    const secret = generateTotpSecret();
    const now = nowIso();
    insertTenant.run(tenantId, account.tenantName, now);
    insertUser.run(
      userId,
      tenantId,
      account.email,
      account.name,
      hashPassword(account.password),
      account.role,
      secret,
      account.canApprove,
      now,
      now,
      now,
    );
    created.push({ ...account, secret, tenantId, userId });
  }
  return created;
}

export function listDemoSecrets(db) {
  return DEMO_ACCOUNTS.map((account) => {
    const user = db.prepare("SELECT totp_secret FROM users WHERE email = ?").get(account.email);
    return { ...account, secret: user?.totp_secret || null };
  });
}
