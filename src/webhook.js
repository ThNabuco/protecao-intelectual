import { hmacSha256Hex, safeEqualHex } from "./crypto.js";
import { sha256Text } from "./ids.js";

export function signAdvSignPayload(secret, body, timestampSec = Math.floor(Date.now() / 1000)) {
  const payload = `${timestampSec}.${body}`;
  const v1 = hmacSha256Hex(secret, payload);
  return `t=${timestampSec},v1=${v1}`;
}

export function verifyAdvSignSignature({ header, body, secret, maxAgeSec, nowSec = Math.floor(Date.now() / 1000) }) {
  if (!header || typeof header !== "string") {
    return { ok: false, reason: "assinatura ausente" };
  }
  const parts = Object.fromEntries(
    header.split(",").map((item) => {
      const [k, ...rest] = item.trim().split("=");
      return [k, rest.join("=")];
    }),
  );
  const timestamp = Number(parts.t);
  const signature = parts.v1;
  if (!Number.isFinite(timestamp) || !signature) {
    return { ok: false, reason: "assinatura malformada" };
  }
  if (Math.abs(nowSec - timestamp) > maxAgeSec) {
    return { ok: false, reason: "aviso antigo" };
  }
  const expected = hmacSha256Hex(secret, `${timestamp}.${body}`);
  if (!safeEqualHex(expected, signature)) {
    return { ok: false, reason: "assinatura falsa" };
  }
  return { ok: true, timestamp, payloadHash: sha256Text(body) };
}
