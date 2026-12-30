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
//  ({"click": "<id>"}), click a chain row ({"row": 1}) or a prior-capsule graph
//  node ({"node": "<capsule_id>"}), drop a file ({"drop": "<its text>"}), hold
//  the next record detail render ({"holdDetail": true} / {"releaseDetail": true}),
//  keep what the page shows now ({"snapshot": true}), or let the anchor call answer.
//  On /bundle: hold the next file read ({"holdRead": true}, then {"releaseRead": true}
//  or {"failRead": true}), hold the offline-shell fetch ({"holdShell": true} /
//  {"releaseShell": true}; "downloaded" is the file saved), or make every later
//  witness check never answer ({"holdWitness": true}).
// "hash" is a fragment taken as written and "dropped" a file's text handed over
// by the landing page. The output's "url" is the address the page last wrote,
// "copied" the link last copied and "copies" how many were.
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

// op.failDigest: SubtleCrypto's digest fails, installed before the page loads so
// the page's own guard wraps it ({call: "all" | n, mode: "reject" | "throw"}).
if (op.failDigest) {
  const subtle = globalThis.crypto.subtle;
  const real = subtle.digest.bind(subtle);
  let calls = 0;
  subtle.digest = (...args) => {
    calls++;
    if (op.failDigest.call !== "all" && calls !== op.failDigest.call) return real(...args);
    if (op.failDigest.mode === "throw") throw new Error("digest unavailable");
    return Promise.reject(new Error("digest rejected"));
  };
}

// The page's asynchronous work still under way: its WebCrypto calls, and the
// file and blob reads this stub hands it. settle() waits for it to reach zero.
let pending = 0;
const tracked = (work) => { pending++; return work.finally(() => { pending--; }); };
for (const name of ["digest", "importKey", "exportKey", "sign", "verify"]) {
  const subtle = globalThis.crypto.subtle;
  if (!subtle) break;
  const real = subtle[name].bind(subtle);
  subtle[name] = (...args) => tracked(real(...args));
}

if (op.freezeSubtle) Object.freeze(globalThis.crypto.subtle);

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
// The rows and graph nodes a page wires up, found in the HTML it wrote.
const rows = [];
elements.chainTableContent = { ...element(), querySelectorAll() {
  rows.length = 0;
  for (const [, idx] of this.innerHTML.matchAll(/data-idx='(\d+)'/g))
    rows.push({ ...element(), listeners: {}, getAttribute: () => idx });
  return rows;
} };
let nodes = {};
const graphNodes = () => {
  nodes = {};
  return [...(elements.graphContent?.innerHTML || "").matchAll(/<div class='gn gn-capsule[^']*'>.*?<code class='gn-digest'>([^<]*)<\/code>/g)]
    .map(([, digest]) => (nodes[digest] = { ...element(), listeners: {},
      querySelector: () => ({ textContent: digest, style: {} }) }));
};
const documentListeners = {};
let holdNextRead = false, heldRead = null;
globalThis.FileReader = class {
  readAsText(file) {
    const done = () => { this.result = file.text; this.onload(); };
    if (!holdNextRead) { pending++; setTimeout(() => { pending--; done(); }, 0); return; }
    holdNextRead = false;
    heldRead = { done, fail: () => this.onerror() };
  }
};
let downloaded = "";
URL.createObjectURL = (blob) => { tracked(blob.text().then((text) => { downloaded = text; })); return "blob:x"; };
URL.revokeObjectURL = () => {};
globalThis.window = globalThis;
globalThis.document = {
  getElementById: (id) => (elements[id] ||= element()),
  addEventListener: (type, fn) => { documentListeners[type] = fn; },
  querySelectorAll: (selector) => (selector === ".gn-capsule" ? graphNodes() : []),
  querySelector: () => null,
  body: { ...element(), getAttribute: () => op.capsuleId || null, removeChild: () => {} },
  createElement: () => ({ ...element(), click: () => {} }),
};
globalThis.location = { hash: "", pathname: op.bundle ? "/bundle" : "/v/x", search: "", origin: "http://verify.example", protocol: "http:" };
let url = "", copied = "", copies = 0;
// as in a browser, replaceState moves location.hash with the address
globalThis.history = { replaceState: (state, title, to) => {
  url = to;
  if (to.includes("#")) location.hash = to.slice(to.indexOf("#"));
} };
Object.defineProperty(globalThis, "navigator", { configurable: true,
  value: { clipboard: { writeText: async (text) => { copied = text; copies++; } } } });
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

// The page renders asynchronously: it has drawn when none of its work is under
// way. A few turns of the event loop in a row, so that a promise chain between
// two calls is never taken for the end.
async function settle() {
  for (let idle = 0; idle < 5; idle = pending ? 0 : idle + 1)
    await new Promise((r) => setImmediate(r));
}
await settle();
const shown = (id) => (elements[id]?.innerHTML || "") || (elements[id]?.textContent || "");
const view = () => ({
  ...Object.fromEntries(op.ids.map((id) => [id, shown(id)])),
  display: Object.fromEntries(Object.entries(elements).map(([id, el]) => [id, el.style.display || ""])),
  classes: Object.fromEntries(Object.entries(elements).map(([id, el]) => [id, el.className || ""])),
  url, copied, copies, downloaded,
});
const snapshots = [];
let release = null, releaseDetail = null, releaseShell = null;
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
  } else if (step.holdDetail) {
    const real = globalThis.AacCrypto;
    const gate = new Promise((resolve) => { releaseDetail = resolve; });
    globalThis.AacCrypto = { ...real, verifyDisclosureEnvelope: async (...args) => {
      globalThis.AacCrypto = real;
      await gate;
      return real.verifyDisclosureEnvelope(...args);
    } };
  } else if (step.releaseDetail) {
    releaseDetail();
  } else if (step.holdRead) {
    holdNextRead = true;
  } else if (step.releaseRead) {
    heldRead.done();
  } else if (step.failRead) {
    heldRead.fail();
  } else if (step.holdShell) {
    globalThis.fetch = () => new Promise((resolve) => {
      releaseShell = () => resolve({ text: async () => "shell:@@BUNDLE_FRAGMENT@@" });
    });
  } else if (step.releaseShell) {
    releaseShell();
  } else if (step.breakDraw) {
    // the next write of the check panel throws, once
    const el = document.getElementById("ritualMount");
    let html = el.innerHTML, broken = true;
    Object.defineProperty(el, "innerHTML", { get: () => html, set: (value) => {
      if (broken) { broken = false; throw new TypeError("cannot draw"); }
      html = value;
    } });
  } else if (step.holdWitness) {
    globalThis.WitnessCheck = { ...globalThis.WitnessCheck, checkWitnessEvidence: () => new Promise(() => {}) };
  } else if ("row" in step) {
    rows[step.row].listeners.click.call(rows[step.row]);
  } else if ("node" in step) {
    nodes[step.node].listeners.click();
  } else if ("drop" in step) {
    documentListeners.drop({ preventDefault: () => {},
      dataTransfer: { files: [{ size: step.drop.length, text: step.drop }] } });
  } else if (step.snapshot) {
    snapshots.push(view());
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
process.stdout.write(JSON.stringify({
  ...view(),
  snapshots,
  ritualDisplay: elements.ritualSection?.style.display || "",
}));
