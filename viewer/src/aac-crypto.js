// Deliberately import the browser-safe modules from the pinned package rather
// than its aggregate entrypoint, which also exports producer-envelope CBOR.
import { computeCapsuleId, verifyClass1 } from "../node_modules/@action-state-group/agent-action-capsule/dist/verify.js";
import { decodeFragment, encodeFragment, verifyBundle } from "../node_modules/@action-state-group/agent-action-capsule/dist/bundle.js";
import { verifyDisclosureEnvelope } from "../node_modules/@action-state-group/agent-action-capsule/dist/disclosure-envelope.js";
import { jcs, jsonDigest, probeEd25519 } from "../node_modules/@action-state-group/agent-action-capsule/dist/json.js";
import { sha256 } from "../node_modules/@action-state-group/agent-action-capsule/dist/sha256.js";
import { verifyRecordSignature } from "../node_modules/@action-state-group/agent-action-capsule/dist/producer-envelope-verification.js";

// Strict cofactorless Ed25519 (RFC 8032 5.1.7): refuses a non-canonical or
// small-order key or R and S >= L, with no WebCrypto. The package does not
// export it from its entry point, so it is imported from the module that
// defines it; package.json pins the version.
import { verifyEd25519 } from "../node_modules/@action-state-group/cll/dist/chunk-L6ZLKNEI.js";

const text = new TextDecoder("utf-8", { fatal: true });

/** The browser-facing boundary for the hosted viewer.  Presentation code uses
 * this object; all AAC canonicalization and verification stays upstream. */
globalThis.AacCrypto = Object.freeze({
  computeCapsuleId,
  verifyClass1,
  verifyDisclosureEnvelope,
  verifyBundle,
  verifyRecordSignature,
  probeEd25519,
  encodeFragment,
  decodeFragment,
  jsonDigest,
  sha256,
  verifyEd25519,
  canonicalPayloadText(value) {
    return text.decode(jcs(value));
  },
});
