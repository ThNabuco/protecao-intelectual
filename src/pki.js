import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

function run(args, options = {}) {
  const result = spawnSync("openssl", args, {
    encoding: options.encoding === null ? null : "utf8",
    input: options.input,
    maxBuffer: 20 * 1024 * 1024,
  });
  if (result.status !== 0 && !options.allowFail) {
    const err = (result.stderr || result.stdout || "").toString();
    throw new Error(`openssl ${args[0]} falhou: ${err}`);
  }
  return result;
}

export function ensureDemoPki(pkiDir) {
  fs.mkdirSync(pkiDir, { recursive: true });
  const caKey = path.join(pkiDir, "ca.key");
  const caCrt = path.join(pkiDir, "ca.crt");
  const tsaKey = path.join(pkiDir, "tsa.key");
  const tsaCrt = path.join(pkiDir, "tsa.crt");
  const serial = path.join(pkiDir, "tsaserial");
  const cnf = path.join(pkiDir, "tsa.cnf");

  if (!fs.existsSync(caCrt) || !fs.existsSync(tsaCrt) || !fs.existsSync(tsaKey)) {
    run([
      "req", "-new", "-x509", "-days", "3650", "-newkey", "rsa:2048", "-nodes",
      "-keyout", caKey, "-out", caCrt,
      "-subj", "/CN=PI Demo Root CA/O=Protecao Intelectual Demonstracao",
    ]);
    const csr = path.join(pkiDir, "tsa.csr");
    run([
      "req", "-new", "-newkey", "rsa:2048", "-nodes",
      "-keyout", tsaKey, "-out", csr,
      "-subj", "/CN=PI Demo Timestamp Authority/O=Protecao Intelectual Demonstracao",
    ]);
    const ext = path.join(pkiDir, "tsa.ext");
    fs.writeFileSync(
      ext,
      "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n",
    );
    run([
      "x509", "-req", "-in", csr, "-CA", caCrt, "-CAkey", caKey, "-CAcreateserial",
      "-out", tsaCrt, "-days", "3650", "-extfile", ext,
    ]);
    fs.writeFileSync(serial, "01\n");
  }

  fs.writeFileSync(
    cnf,
    `[ tsa ]
default_tsa = tsa_config1

[ tsa_config1 ]
dir = ${pkiDir}
serial = $dir/tsaserial
crypto_device = builtin
signer_cert = $dir/tsa.crt
certs = $dir/ca.crt
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.5.6
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = yes
ess_cert_id_alg = sha256
`,
  );

  return {
    pkiDir,
    caCrt,
    tsaCrt,
    chainPem: `${fs.readFileSync(tsaCrt, "utf8")}\n${fs.readFileSync(caCrt, "utf8")}`,
    authority: "PI Demo Timestamp Authority (simulacao SafeWeb)",
  };
}

export function stampHash(pki, sha256Hex) {
  const tmp = fs.mkdtempSync(path.join(pki.pkiDir, "stamp-"));
  try {
    const query = path.join(tmp, "req.tsq");
    const reply = path.join(tmp, "resp.tsr");
    run(["ts", "-query", "-digest", sha256Hex, "-sha256", "-cert", "-no_nonce", "-out", query]);
    run(["ts", "-reply", "-config", path.join(pki.pkiDir, "tsa.cnf"), "-queryfile", query, "-out", reply]);
    const token = fs.readFileSync(reply);
    const text = run(["ts", "-reply", "-in", reply, "-text"]).stdout;
    return {
      tokenB64: token.toString("base64"),
      token,
      serial: matchField(text, /Serial number:\s*(.+)/i),
      stampedAt: parseStampTime(matchField(text, /Time stamp:\s*(.+)/i)),
      authority: pki.authority,
      chainPem: pki.chainPem,
      algorithm: "SHA-256",
      text,
    };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

export function verifyStamp({ tokenB64, sha256Hex, chainPem, pkiDir }) {
  const tmp = fs.mkdtempSync(path.join(pkiDir, "verify-"));
  try {
    const tokenPath = path.join(tmp, "resp.tsr");
    const caPath = path.join(tmp, "chain.pem");
    fs.writeFileSync(tokenPath, Buffer.from(tokenB64, "base64"));
    fs.writeFileSync(caPath, chainPem);
    const result = run(
      ["ts", "-verify", "-digest", sha256Hex, "-in", tokenPath, "-CAfile", caPath],
      { allowFail: true },
    );
    const output = `${result.stdout || ""}${result.stderr || ""}`;
    return {
      ok: result.status === 0 && /Verification:\s*OK/i.test(output),
      output,
    };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function matchField(text, regex) {
  const match = String(text).match(regex);
  return match ? match[1].trim() : null;
}

function parseStampTime(value) {
  if (!value) return null;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString();
}
