import { id, nowIso, sha256Hex } from "./ids.js";
import { stampHash } from "./pki.js";
import { signAdvSignPayload } from "./webhook.js";

export function createIntegrations({ db, config, pki }) {
  return {
    auth: createLocalAuth(),
    timestamp: config.integrations.timestamp === "real" ? createRealSafeWeb({ config }) : createSimulatedSafeWeb({ db, pki }),
    signature: config.integrations.signature === "real" ? createRealAdvSign({ config }) : createSimulatedAdvSign({ db, config }),
    notify: config.integrations.notify === "real" ? createRealArOnline({ config }) : createSimulatedArOnline({ db }),
  };
}

function providerAvailable(db, name) {
  const row = db.prepare("SELECT available FROM provider_state WHERE name = ?").get(name);
  return !row || row.available === 1;
}

function createLocalAuth() {
  return {
    name: "local",
    simulated: false,
    note: "Login próprio e trocável. Não decide SafeID nem PluroSign.",
  };
}

function createSimulatedSafeWeb({ db, pki }) {
  return {
    name: "safeweb-simulated",
    simulated: true,
    async stamp({ sha256 }) {
      if (!providerAvailable(db, "safeweb")) {
        const error = new Error("SafeWeb simulada indisponível");
        error.code = "PROVIDER_DOWN";
        throw error;
      }
      return stampHash(pki, sha256);
    },
  };
}

function createRealSafeWeb({ config }) {
  return {
    name: "safeweb",
    simulated: false,
    async stamp() {
      const error = new Error("A SafeWeb real está configurada, mas esta entrega não chama o fornecedor.");
      error.code = "PROVIDER_DOWN";
      error.detail = { urlConfigured: Boolean(config.credentials.safeweb) };
      throw error;
    },
  };
}

function createSimulatedAdvSign({ db, config }) {
  return {
    name: "advsign-simulated",
    simulated: true,
    async createEnvelope({ contractId, externalRef, signers }) {
      if (!providerAvailable(db, "advsign")) {
        const error = new Error("ADV Sign simulada indisponível");
        error.code = "PROVIDER_DOWN";
        throw error;
      }
      return {
        envelopeId: id("env_"),
        externalRef,
        status: "sent",
        signers: signers.map((signer) => ({ ...signer, status: "pending" })),
        simulated: true,
      };
    },
    buildWebhook({ eventId, type, envelopeId, contractId }) {
      const body = JSON.stringify({
        id: eventId,
        type,
        envelope_id: envelopeId,
        external_ref: contractId,
        simulated: true,
      });
      return {
        body,
        header: signAdvSignPayload(config.advsignWebhookSecret, body),
      };
    },
  };
}

function createRealAdvSign({ config }) {
  return {
    name: "advsign",
    simulated: false,
    async createEnvelope() {
      const error = new Error("A ADV Sign real está configurada, mas esta entrega não chama o fornecedor.");
      error.code = "PROVIDER_DOWN";
      error.detail = { urlConfigured: Boolean(config.credentials.advsign) };
      throw error;
    },
    buildWebhook() {
      throw new Error("Aviso real da ADV Sign ainda não está ligado nesta entrega.");
    },
  };
}

function createSimulatedArOnline({ db }) {
  return {
    name: "aronline-simulated",
    simulated: true,
    async send({ notificationId, channels }) {
      if (!providerAvailable(db, "aronline")) {
        const error = new Error("AR Online simulada indisponível");
        error.code = "PROVIDER_DOWN";
        throw error;
      }
      const sentAt = nowIso();
      return {
        providerRef: id("ar_"),
        sentAt,
        channels: channels.map((channel) => ({
          channel,
          status: "enviado",
          providerRef: id("ch_"),
        })),
        report: {
          title: "Relatório de evidências",
          origem: "envio simulado pela AR Online",
          notificationId,
          sentAt,
          note: "Cópia guardada pela Proteção Intelectual. O carimbo do registro da obra é outro, feito com Carimbo ICP-Brasil simulado.",
        },
      };
    },
  };
}

function createRealArOnline({ config }) {
  return {
    name: "aronline",
    simulated: false,
    async send() {
      const error = new Error("A AR Online real está configurada, mas esta entrega não chama o fornecedor.");
      error.code = "PROVIDER_DOWN";
      error.detail = { urlConfigured: Boolean(config.credentials.aronline) };
      throw error;
    },
  };
}

export function setProviderAvailable(db, name, available) {
  db.prepare("UPDATE provider_state SET available = ? WHERE name = ?").run(available ? 1 : 0, name);
}

export function hashBuffer(buffer) {
  return sha256Hex(buffer);
}
