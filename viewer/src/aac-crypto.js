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

// A digest that fails (SubtleCrypto throwing or rejecting) must never read as
// a record that is invalid or altered. The package this page calls, and this
// page's own MMR and witness code, all turn a thrown digest into a negative
// finding inside their own catch blocks, so the failure is recorded here, at
// the one place every SHA-256 call passes, and each consumer of a negative
// verdict asks whether a digest failed while it ran (digestFailures()).
// Where no SubtleCrypto digest exists the package falls back to its own
// SHA-256, so nothing is recorded. Installed once; a later script that loads
// this file again leaves the first wrapper (and its count) in place.
let digestFailureCount = 0;
// True where a SubtleCrypto digest exists but could not be wrapped, so a failure
// of it cannot be seen. A consumer then trusts no negative result (digestWatched()
// says false); a positive result is unchanged.
let digestUnobservable = false;
function installDigestGuard() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.digest !== "function") return;
  if (subtle.digest.guarded) return;
  const real = subtle.digest.bind(subtle);
  const guarded = function digest(...args) {
    let pending;
    try {
      pending = real(...args);
    } catch (e) {
      digestFailureCount++;
      throw e;
    }
    return Promise.resolve(pending).catch((e) => {
      digestFailureCount++;
      throw e;
    });
  };
  guarded.guarded = true;
  try {
    subtle.digest = guarded;
  } catch (e) {
    // A frozen SubtleCrypto: see digestUnobservable.
  }
  if (subtle.digest !== guarded) digestUnobservable = true;
}
installDigestGuard();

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
  digestFailures() {
    return digestFailureCount;
  },
  digestWatched() {
    return !digestUnobservable;
  },
  canonicalPayloadText(value) {
    return text.decode(jcs(value));
  },
});
