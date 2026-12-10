// SPDX-License-Identifier: Apache-2.0
// Loads a verification page's own scripts, in page order, against a DOM stub
// that keeps what the page writes, with the input in the URL fragment as a
// reader would open it.
//
// argv: a JSON file listing the script files in page order. stdin:
// {"bundle": <bundle> | "records": [...], "noEd25519": bool, "ids": [...]}
import { readFileSync } from "node:fs";
import vm from "node:vm";

const op = JSON.parse(readFileSync(0, "utf8"));

if (op.noEd25519) {
  // A runtime whose WebCrypto has no Ed25519, as older iOS did.
  const real = globalThis.crypto.subtle;
  const refuse = (name) => (...args) => {
    const alg = args.find((a) => a === "Ed25519" || a?.name === "Ed25519");
    if (alg) return Promise.reject(new DOMException("no Ed25519", "NotSupportedError"));
    return real[name](...args);
  };
  const subtle = { digest: refuse("digest"), importKey: refuse("importKey"), verify: refuse("verify"),
    exportKey: refuse("exportKey"), sign: refuse("sign") };
  Object.defineProperty(globalThis, "crypto", { value: { subtle }, configurable: true });
}

// A page served without a secure context has no SubtleCrypto at all.
if (op.noSubtle) Object.defineProperty(globalThis, "crypto", { value: {}, configurable: true });

const elements = {};
const element = () => ({
  innerHTML: "", textContent: "", value: "", style: {}, disabled: false,
  classList: { add: () => {}, remove: () => {}, contains: () => false, toggle: () => {} },
  addEventListener: () => {}, setAttribute: () => {}, getAttribute: () => "", appendChild: () => {},
  querySelectorAll: () => [], querySelector: () => null,
});
globalThis.window = globalThis;
globalThis.document = {
  getElementById: (id) => (elements[id] ||= element()),
  addEventListener: () => {},
  querySelectorAll: () => [],
  querySelector: () => null,
  body: element(),
  createElement: element,
};
globalThis.location = { hash: "", pathname: op.records ? "/v/x" : "/bundle", search: "", origin: "http://verify.example", protocol: "http:" };
globalThis.history = { replaceState: () => {} };
globalThis.fetch = () => Promise.reject(new Error("offline"));

const scripts = JSON.parse(readFileSync(process.argv[2], "utf8"));
const load = (path) => vm.runInThisContext(readFileSync(path, "utf8"), { filename: path });
let next = 0;
// up to the AAC library: the fragment encoder is the page's own
while (typeof globalThis.AacCrypto === "undefined") load(scripts[next++]);
// op.embedded: the downloaded copy carries its bundle itself, with no fragment
if (!op.embedded) location.hash = op.records
  ? "#" + Buffer.from(JSON.stringify(op.records)).toString("base64")
  : "#" + AacCrypto.encodeFragment(op.bundle);
scripts.slice(next).forEach(load);

// The page renders asynchronously: done when what it wrote stops changing.
let last = "", quiet = 0;
for (let i = 0; i < 400 && quiet < 10; i++) {
  await new Promise((r) => setTimeout(r, 20));
  const now = JSON.stringify(op.ids.map((id) => [elements[id]?.innerHTML, elements[id]?.textContent]));
  quiet = now === last && (elements.ritualMount?.innerHTML || "") !== "" ? quiet + 1 : 0;
  last = now;
}
process.stdout.write(JSON.stringify(Object.fromEntries(
  op.ids.map((id) => [id, (elements[id]?.innerHTML || "") || (elements[id]?.textContent || "")]))));
