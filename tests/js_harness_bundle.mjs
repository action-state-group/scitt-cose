// SPDX-License-Identifier: Apache-2.0
// Minimal Node harness so tests can exercise hosted_profiles.hosted's real
// BUNDLE_JS (and MMR_JS, which it depends on for completeness-certificate
// checks) directly -- not a reimplementation of either in Python.
//
// Loaded with vm.runInThisContext (not `new Function(...)`) so top-level
// `function` declarations become real globals, exactly like a <script src>
// tag would in a browser -- `new Function(src)()` instead wraps the body in
// a private function scope and none of it would be reachable here.
//
// Reads one JSON "op" on stdin naming a pure (non-DOM) function exported by
// mmr.js/bundle.js and its arguments, calls it, awaits it if async, and
// prints the JSON result to stdout.
import { readFileSync } from "node:fs";
import vm from "node:vm";

// Minimal DOM/BOM shims -- only what bundle.js's *pure* functions touch
// transitively (none of them do; this covers the render/bootstrap tail that
// still runs once at load time, harmlessly, against these no-ops).
globalThis.window = globalThis;
globalThis.document = {
  getElementById: () => null,
  addEventListener: () => {},
  body: { appendChild: () => {}, removeChild: () => {} },
  createElement: () => ({}),
};
globalThis.location = { hash: "", pathname: "/bundle", search: "", origin: "http://verify.example", protocol: "http:" };
globalThis.history = { replaceState: () => {} };
// Node 21+ ships a partial, getter-only `navigator` global already -- no
// shim needed (nothing in the pure functions under test touches it).

const op = JSON.parse(readFileSync(0, "utf8"));

// op.failDigest makes SubtleCrypto's digest fail, as a browser can when the
// call rejects. It is installed before the page scripts load, so the page's own
// guard wraps it exactly as it wraps a real one: {call: "all" | n, mode:
// "reject" | "throw"}; the other calls reach the real digest. op.noSubtle
// removes SubtleCrypto altogether (an insecure context).
if (op.failDigest) {
  const real = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
  let calls = 0;
  globalThis.crypto.subtle.digest = (...args) => {
    calls++;
    if (op.failDigest.call !== "all" && calls !== op.failDigest.call) return real(...args);
    if (op.failDigest.mode === "throw") throw new Error("digest unavailable");
    if (op.failDigest.mode === "unsupported") return Promise.reject(new DOMException("unsupported", "NotSupportedError"));
    return Promise.reject(new Error("digest rejected"));
  };
}
// op.freezeSubtle: a SubtleCrypto the page cannot wrap, so a failure of it is unseen.
if (op.freezeSubtle) Object.freeze(globalThis.crypto.subtle);
if (op.noSubtle) Object.defineProperty(globalThis, "crypto", { configurable: true, value: {} });

const mmrSrc = readFileSync(process.argv[2], "utf8");
const bundleSrc = readFileSync(process.argv[3], "utf8");
const cryptoSrc = readFileSync(new URL("../viewer/dist/aac-crypto.js", import.meta.url), "utf8");
vm.runInThisContext(cryptoSrc, { filename: "aac-crypto.js" });
// The bundle uses the canonical verifier for Evidence Bundle v2 and retains
// this legacy verifier only for already-issued certificate compatibility.
vm.runInThisContext(mmrSrc, { filename: "mmr.js" });
const witnessSrc = readFileSync(new URL("../viewer/dist/witness-check.js", import.meta.url), "utf8");
vm.runInThisContext(witnessSrc, { filename: "witness-check.js" });
vm.runInThisContext(bundleSrc, { filename: "bundle.js" });

async function main() {
  let result;
  // op.verified replaces the library's Bundle result, for a finding the pinned
  // library does not report yet.
  if (op.verified) globalThis.AacCrypto = { ...globalThis.AacCrypto, verifyBundle: async () => op.verified };
  switch (op.fn) {
    case "decodeFragment":
      result = decodeFragment(op.hash);
      break;
    case "extractDroppedBundle":
      result = extractDroppedBundle(op.text);
      break;
    case "extractThenCheckCompleteness":
      result = await checkCompleteness(extractDroppedBundle(op.text));
      break;
    case "encodeFragment":
      result = encodeFragment(op.obj);
      break;
    case "encodeThenDecode":
      result = decodeFragment(encodeFragment(op.obj));
      break;
    case "checkCompleteness":
      result = await checkCompleteness(op.bundle);
      break;
    case "crossCheckSelfReport":
      // an array carries the page's per-record digest flags as a property
      if (op.gradesDigestFailed) op.grades.digestFailed = op.gradesDigestFailed;
      result = await crossCheckSelfReport(op.bundle, op.records, op.integrity, op.grades);
      break;
    case "evaluateBundleRitual":
      result = await evaluateBundleRitual(op.records, op.completeness, op.crossCheck, op.integrity, op.disclosures);
      break;
    case "buildBundlePrivlog":
      result = await buildBundlePrivlog(op.records, op.disclosures);
      break;
    case "verifyCapsuleDigests":
      result = await verifyCapsuleDigests(op.data, op.disclosures);
      break;
    case "canonicalPayloadText":
      result = canonicalPayloadText(op.payload);
      break;
    case "payloadPreview":
      result = payloadPreview(op.payload);
      break;
    case "payloadCellHtml":
      result = payloadCellHtml(op.entry, op.recomputedDigest);
      break;
    case "parseAac":
      result = parseAac(op.data);
      break;
    case "findChainGaps":
      result = findChainGaps(op.capsules);
      break;
    case "annotateRecords":
      result = annotateRecords(op.capsules, op.integrity);
      break;
    case "computeCapsuleId":
      result = await computeCapsuleId(op.capsule);
      break;
    case "verifyCapsuleIds":
      result = await Promise.all(op.capsules.map(verifyCapsuleId));
      break;
    case "verifyCapsuleId":
      result = await verifyCapsuleId(op.capsule);
      break;
    case "evaluateBundleRitual":
      result = await evaluateBundleRitual(op.records, op.completeness, op.crossCheck, op.integrity);
      break;
    case "checkWitness": {
      const list = op.list == null ? null : WitnessCheck.parseWitnessList(op.list);
      const checked = await WitnessCheck.checkWitnessEvidence(op.bundle, MMR, list);
      result = { checked, described: describeWitness(checked, op.listName || "") };
      break;
    }
    default:
      throw new Error("unknown fn: " + op.fn);
  }
  process.stdout.write(JSON.stringify(result));
}

main().catch((e) => {
  process.stderr.write(String((e && e.stack) || e));
  process.exit(1);
});
