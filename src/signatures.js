// Catálogo das plataformas de assinatura. Tudo simulado nesta versão:
// nenhuma credencial é pedida e nenhum fornecedor é chamado.

export const SIGNATURE_PROVIDERS = [
  {
    key: "advsign",
    name: "ADV Sign",
    icp: false,
    use: "Para fluxos de assinatura que não precisam de certificado ICP-Brasil.",
  },
  {
    key: "plurosign",
    name: "PluroSign",
    icp: true,
    use: "Para fluxos que precisam de certificado ICP-Brasil.",
  },
  {
    key: "safeweb",
    name: "SafeWeb",
    icp: true,
    use: "Para fluxos que precisam de certificado ICP-Brasil.",
  },
  {
    key: "docusign",
    name: "DocuSign",
    icp: false,
    external: true,
    use: "Outra plataforma de assinatura. Recebe o arquivo do contrato assinado fora da Proteção Intelectual e guarda o SHA-256 dele.",
  },
  {
    key: "outra",
    name: "Outra plataforma",
    icp: false,
    external: true,
    custom: true,
    use: "Espaço para ligar outra plataforma de assinatura quando for preciso.",
  },
];

export function providerInfo(key) {
  return SIGNATURE_PROVIDERS.find((p) => p.key === key) || null;
}

export function listIntegrations(db, tenantId) {
  const rows = db.prepare("SELECT * FROM signature_integrations WHERE tenant_id = ?").all(tenantId);
  const byKey = new Map(rows.map((r) => [r.provider, r]));
  return SIGNATURE_PROVIDERS.map((p) => {
    const row = byKey.get(p.key);
    // A ADV Sign já era a plataforma usada antes desta tela existir, então começa habilitada.
    const enabled = row ? row.enabled === 1 : p.key === "advsign";
    const connected = row ? row.connected_simulated === 1 : p.key === "advsign";
    const name = p.custom && row?.custom_name ? row.custom_name : p.name;
    return { ...p, name, enabled, connected, customName: row?.custom_name || "", updatedAt: row?.updated_at || null };
  });
}

export function enabledIntegrations(db, tenantId) {
  return listIntegrations(db, tenantId).filter((p) => p.enabled);
}

export function providerLabel(db, tenantId, key) {
  const found = listIntegrations(db, tenantId).find((p) => p.key === key);
  if (found) return found;
  const info = providerInfo(key);
  return info ? { ...info, enabled: false } : { key, name: "ADV Sign", icp: false, enabled: false };
}

export function saveIntegration(db, { tenantId, provider, enabled, connected, customName, userId }) {
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO signature_integrations (tenant_id, provider, enabled, connected_simulated, custom_name, updated_by, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (tenant_id, provider) DO UPDATE SET
       enabled = excluded.enabled,
       connected_simulated = excluded.connected_simulated,
       custom_name = COALESCE(excluded.custom_name, signature_integrations.custom_name),
       updated_by = excluded.updated_by,
       updated_at = excluded.updated_at`,
  ).run(tenantId, provider, enabled ? 1 : 0, connected ? 1 : 0, customName ?? null, userId, now);
}
