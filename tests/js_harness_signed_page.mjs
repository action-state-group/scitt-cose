// SPDX-License-Identifier: Apache-2.0
// Loads a verification page's own scripts, in page order, against a DOM stub
// that keeps what the page writes, with the input in the URL fragment as a
// reader would open it.
//
// argv: a JSON file listing the script files in page order. stdin:
// {"bundle": <bundle> | "records": [...] | "fragment": <any>, "noEd25519": bool,
//  "ids": [...], "capsuleId": "<the /v/ URL id>", "steps": [{"paste": "<json>"} |
//  {"anchor": <anchor-status answer>} | {"holdRender": true} | {"release": true}]}. Steps act after the page has loaded,
//  as a reader does: paste and click Load, click a copy-link button
//  ({"click": "<id>"}), or let the anchor call answer.
// "hash" is a fragment taken as written and "dropped" a file's text handed over
// by the landing page. The output's "url" is the address the page last wrote,
// "copied" the link last copied.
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
  listeners: {}, addEventListener(type, fn) { this.listeners[type] = fn; },
  setAttribute: () => {}, getAttribute: () => "", appendChild: () => {},
  querySelectorAll: () => [], querySelector: () => null,
});
globalThis.window = globalThis;
globalThis.document = {
  getElementById: (id) => (elements[id] ||= element()),
  addEventListener: () => {},
  querySelectorAll: () => [],
  querySelector: () => null,
  body: { ...element(), getAttribute: () => op.capsuleId || null },
  createElement: element,
};
globalThis.location = { hash: "", pathname: op.bundle ? "/bundle" : "/v/x", search: "", origin: "http://verify.example", protocol: "http:" };
let url = "", copied = "";
// as in a browser, replaceState moves location.hash with the address
globalThis.history = { replaceState: (state, title, to) => {
  url = to;
  if (to.includes("#")) location.hash = to.slice(to.indexOf("#"));
} };
Object.defineProperty(globalThis, "navigator", { configurable: true,
  value: { clipboard: { writeText: async (text) => { copied = text; } } } });
if (op.dropped !== undefined) {
  let held = op.dropped;
  globalThis.sessionStorage = { getItem: () => held, removeItem: () => { held = null; }, setItem: () => {} };
}
let answerAnchor = null;
globalThis.fetch = op.capsuleId
  ? () => new Promise((resolve) => { answerAnchor = (body) => resolve({ json: async () => body }); })
  : () => Promise.reject(new Error("offline"));

const scripts = JSON.parse(readFileSync(process.argv[2], "utf8"));
const load = (path) => vm.runInThisContext(readFileSync(path, "utf8"), { filename: path });
let next = 0;
// up to the AAC library: the fragment encoder is the page's own
while (typeof globalThis.AacCrypto === "undefined") load(scripts[next++]);
// op.embedded: the downloaded copy carries its bundle itself, with no fragment
const fragment = op.records ?? op.fragment;
if (!op.embedded && (op.bundle || fragment !== undefined)) location.hash = op.bundle
  ? "#" + AacCrypto.encodeFragment(op.bundle)
  : "#" + Buffer.from(JSON.stringify(fragment)).toString("base64");
if (op.hash !== undefined) location.hash = "#" + op.hash;
scripts.slice(next).forEach(load);

// The page renders asynchronously: done when what it wrote stops changing.
async function settle() {
  let last = "", quiet = 0;
  for (let i = 0; i < 400 && quiet < 10; i++) {
    await new Promise((r) => setTimeout(r, 20));
    const now = JSON.stringify(op.ids.map((id) => [elements[id]?.innerHTML, elements[id]?.textContent]));
    const drawn = (elements.ritualMount?.innerHTML || "") !== "";
    // a page driven by steps may rightly draw no panel at all
    quiet = now === last && (drawn || op.steps) ? quiet + 1 : 0;
    last = now;
  }
}
await settle();
let release = null;
for (const step of op.steps || []) {
  if (step.holdRender) {
    // the next render stops at its first await after hashing, until released
    const real = globalThis.AacCrypto;
    const gate = new Promise((resolve) => { release = resolve; });
    // the library's exports are read-only: stand a copy in for one call
    globalThis.AacCrypto = { ...real, computeCapsuleId: real.computeCapsuleId,
      probeEd25519: async () => {
        globalThis.AacCrypto = real;
        await gate;
        return real.probeEd25519();
      } };
  } else if (step.release) {
    release();
  } else if ("paste" in step) {
    document.getElementById("capsuleJson").value = step.paste;
    document.getElementById("bundleJson").value = step.paste;
    document.getElementById("loadBtn").listeners.click();
  } else if ("click" in step) {
    document.getElementById(step.click).listeners.click();
  } else {
    answerAnchor(step.anchor);
  }
  // "noWait" lets the next step overtake the renders this one started
  if (!step.noWait) await settle();
}
const shown = (id) => (elements[id]?.innerHTML || "") || (elements[id]?.textContent || "");
process.stdout.write(JSON.stringify({
  ...Object.fromEntries(op.ids.map((id) => [id, shown(id)])),
  ritualDisplay: elements.ritualSection?.style.display || "",
  url, copied,
}));
