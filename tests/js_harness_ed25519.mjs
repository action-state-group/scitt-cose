// SPDX-License-Identifier: Apache-2.0
// Runs the pages' two Ed25519 checks, and the function both call, on a browser
// whose WebCrypto has no Ed25519: any use of it is counted and refused.
//
// argv: a JSON file listing the script files to load, in page order. stdin:
// {"raw": [...], "checkpoints": [...], "statements": [...]}.
import { readFileSync } from "node:fs";
import vm from "node:vm";

const real = globalThis.crypto.subtle;
let ed25519Calls = 0;
const guarded = (name) => (...args) => {
  if (args.some((a) => a === "Ed25519" || a?.name === "Ed25519")) {
    ed25519Calls++;
    return Promise.reject(new DOMException("no Ed25519", "NotSupportedError"));
  }
  return real[name](...args);
};
Object.defineProperty(globalThis, "crypto", {
  value: { subtle: { digest: guarded("digest"), importKey: guarded("importKey"), verify: guarded("verify") } },
  configurable: true,
});
globalThis.window = globalThis;

for (const path of JSON.parse(readFileSync(process.argv[2], "utf8"))) {
  vm.runInThisContext(readFileSync(path, "utf8"), { filename: path });
}

const op = JSON.parse(readFileSync(0, "utf8"));
const bytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));

const raw = (op.raw || []).map((c) =>
  AacCrypto.verifyEd25519(bytes(c.public_key_hex), bytes(c.message_hex), bytes(c.signature_hex)));
const checkpoints = [];
for (const c of op.checkpoints || []) {
  const bundle = { checkpoint: { cose: Buffer.from(c.cose_hex, "hex").toString("base64url") } };
  checkpoints.push((await WitnessCheck.checkWitnessEvidence(bundle, MMR, null)).checkpoint);
}
const statements = [];
for (const c of op.statements || []) {
  try {
    statements.push(await verifyStatementEd25519(bytes(c.cose_hex), c.pubkey_pem));
  } catch (e) {
    statements.push(String(e.message));
  }
}
process.stdout.write(JSON.stringify({ raw, checkpoints, statements, ed25519Calls }));
