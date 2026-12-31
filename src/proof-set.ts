/**
 * Verifies the proof, or the proof set (Trust Tasks SPEC §4.7.4), of a
 * Trust-Task document. A signer that holds an Ed25519 and an ML-DSA key makes
 * a proof with each, and `proof` is then an array. No proof signs another:
 * each is made over the document without the whole `proof` member.
 *
 * {@link readProofs} is everything that needs no key, so a document by the
 * wrong signer is refused before its DID is resolved.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { base58, base64urlnopad } from "@scure/base";

import { JcsLimitExceededError } from "./jcs.js";
import { didKeyVerificationMethod } from "./oob/did-key.js";
import {
  resolveRelationshipKey,
  type DidDocument,
  type DidDocumentResolver,
  type VerificationMethod,
  type VerificationRelationship,
} from "./oob/did-document.js";
import { eddsaJcsHashInput } from "./proof.js";
import { parseRfc3339 } from "./oob/types.js";

export type ProofFailure =
  | "no_proof"
  | "unsupported_suite"
  | "wrong_proof_purpose"
  | "issuer_mismatch"
  | "resolver_failed"
  | "document_too_complex"
  | "proof_invalid";

/** Why {@link readProofs} or a verification refused. Mapped by its callers. */
export class ProofSetError extends Error {
  constructor(
    readonly reason: ProofFailure,
    message: string,
  ) {
    super(message);
    this.name = "ProofSetError";
  }
}

const fail = (reason: ProofFailure, message: string): never => {
  throw new ProofSetError(reason, message);
};

/** One proof whose shape {@link readProofs} has checked. */
export interface ReadProof {
  cryptosuite: string;
  verificationMethod: string;
  proofPurpose: string;
  proofValue: string;
  created?: string;
  expires?: string;
}

const ED25519 = "eddsa-jcs-2022";

/** Most proofs read on one document. */
const MAX_PROOFS = 8;

/** The multicodec prefix of each suite's key. */
const KEY_CODECS: ReadonlyMap<string, readonly [number, number]> = new Map([
  [ED25519, [0xed, 0x01]],
  ["mldsa44-jcs-2024", [0x90, 0x24]],
  ["mldsa65-jcs-2024", [0x91, 0x24]],
  ["mldsa87-jcs-2024", [0x92, 0x24]],
]);

/** The suites this SDK verifies. */
const VERIFIED_SUITES: ReadonlySet<string> = new Set([ED25519]);

/**
 * The proofs of `document`, after every check that needs no key. All of them
 * must be of a suite this SDK verifies, for one of `purposes` and by one
 * signer, `signer` where given; none may have been made in the future or have
 * expired; and one must be an Ed25519 proof.
 */
export function readProofs(
  document: { proof?: unknown },
  expected: {
    purposes?: readonly string[];
    signer?: string;
    now: number;
    clockSkewSecs?: number;
  },
): { signer: string; proofs: ReadProof[] } {
  const raw = document.proof;
  if (!raw || typeof raw !== "object")
    fail("no_proof", "document has no proof");
  const members: unknown[] = Array.isArray(raw) ? raw : [raw];
  if (members.length === 0) fail("no_proof", "the proof set is empty");
  if (members.length > MAX_PROOFS)
    fail("proof_invalid", `more than ${MAX_PROOFS} proofs`);
  let signer = expected.signer;
  for (const member of members) {
    if (!member || typeof member !== "object" || Array.isArray(member))
      fail("proof_invalid", "a member of the proof set is not a proof");
    const p = member as Record<string, unknown>;
    if (
      p.type !== "DataIntegrityProof" ||
      typeof p.cryptosuite !== "string" ||
      !VERIFIED_SUITES.has(p.cryptosuite)
    ) {
      fail("unsupported_suite", `${p.type}/${p.cryptosuite}`);
    }
    if (p.previousProof !== undefined)
      fail("proof_invalid", "a proof chain is not supported");
    const { purposes } = expected;
    if (purposes && !purposes.includes(p.proofPurpose as string)) {
      fail(
        "wrong_proof_purpose",
        `${p.proofPurpose} is not ${purposes.join(" or ")}`,
      );
    }
    if (
      p.proofPurpose !== (members[0] as Record<string, unknown>).proofPurpose
    ) {
      fail("wrong_proof_purpose", "the proofs state different purposes");
    }
    const vm = p.verificationMethod;
    if (typeof vm !== "string" || !vm.includes("#"))
      return fail("proof_invalid", "missing or invalid verificationMethod");
    const controller = vm.slice(0, vm.indexOf("#"));
    signer ??= controller;
    if (controller !== signer)
      fail("issuer_mismatch", `proof signer ${controller} != ${signer}`);
    // A did:key has one verification method, `did:key:z…#z…`; a proof naming
    // any other fragment names no key of it.
    if (
      controller.startsWith("did:key:") &&
      vm !== didKeyVerificationMethod(controller)
    ) {
      fail(
        "proof_invalid",
        `verificationMethod ${vm} is not the did:key's key`,
      );
    }
    if (typeof p.proofValue !== "string" || !p.proofValue.startsWith("z"))
      fail("proof_invalid", "proofValue must be multibase base58btc ('z')");
    checkTimes(p, expected.now, expected.clockSkewSecs ?? 60);
  }
  const proofs = members as ReadProof[];
  if (!proofs.some((p) => p.cryptosuite === ED25519))
    fail("unsupported_suite", "an eddsa-jcs-2022 proof is required");
  return { signer: signer!, proofs };
}

/**
 * Each time may be absent; one that is not RFC 3339 with an offset refuses.
 * A proof has expired at `expires` itself.
 */
function checkTimes(
  proof: Record<string, unknown>,
  now: number,
  skewSecs: number,
): void {
  const { created, expires } = proof;
  if (
    created !== undefined &&
    !(parseRfc3339(created as string) <= now + skewSecs * 1000)
  ) {
    fail("proof_invalid", "the proof was made in the future");
  }
  if (expires !== undefined && !(parseRfc3339(expires as string) > now))
    fail("proof_invalid", "the proof has expired");
}

/** Check the Ed25519 signature of `proof` over `document` with `publicKey`. */
export function checkEd25519(
  document: object,
  proof: ReadProof,
  publicKey: Uint8Array,
): void {
  let input: Uint8Array;
  try {
    input = eddsaJcsHashInput(
      document as Record<string, unknown>,
      proof as unknown as Record<string, unknown>,
    );
  } catch (e) {
    if (e instanceof JcsLimitExceededError)
      return fail("document_too_complex", e.message);
    throw e;
  }
  // 64 bytes take at most 88 base58 characters. Decoding takes quadratic time.
  const value = proof.proofValue.slice(1);
  if (value.length > 88)
    fail("proof_invalid", "signature must be 64 bytes, got more");
  let sig: Uint8Array;
  try {
    sig = base58.decode(value);
  } catch {
    return fail("proof_invalid", "bad base58btc proofValue");
  }
  if (sig.length !== 64)
    fail("proof_invalid", `signature must be 64 bytes, got ${sig.length}`);
  if (!ed25519.verify(sig, input, publicKey))
    fail("proof_invalid", "Ed25519 signature verification failed");
}

/**
 * Verify every one of `proofs` with the key the signer's DID document lists
 * for the proof's purpose. The document is resolved once.
 *
 * A signer whose document declares the `pq` posture must also have made a
 * proof for each ML-DSA suite it lists a key for (SPEC §4.7.4, the
 * published-algorithm rule): otherwise a proof taken out goes unnoticed.
 */
export async function verifyProofs(
  document: object,
  { signer, proofs }: { signer: string; proofs: ReadProof[] },
  resolver: DidDocumentResolver,
): Promise<void> {
  const purpose = proofs[0]!.proofPurpose as VerificationRelationship;
  if (purpose !== "authentication" && purpose !== "assertionMethod")
    fail("wrong_proof_purpose", `${String(purpose)} signs no document`);
  const suites = new Set(proofs.map((p) => p.cryptosuite));
  const keys: Uint8Array[] = [];
  try {
    const did = await resolver.resolveDidDocument(signer);
    const same = { resolveDidDocument: async () => did };
    for (const p of proofs) {
      keys.push(
        await resolveRelationshipKey(
          same,
          signer,
          p.verificationMethod,
          purpose,
        ),
      );
    }
    for (const suite of requiredSuites(did, purpose)) {
      if (!suites.has(suite))
        fail("proof_invalid", `the signer's ${suite} proof is missing`);
    }
  } catch (e) {
    if (e instanceof ProofSetError) throw e;
    fail("resolver_failed", e instanceof Error ? e.message : String(e));
  }
  proofs.forEach((p, i) => checkEd25519(document, p, keys[i]!));
}

/** The suites a signer that declares the `pq` posture must sign with. */
function requiredSuites(
  did: DidDocument,
  purpose: VerificationRelationship,
): string[] {
  if ((did as { cryptoPosture?: unknown }).cryptoPosture !== "pq") return [];
  const abs = (id: string) => (id.startsWith("#") ? did.id + id : id);
  const keys = (did[purpose] ?? []).map((entry) => {
    const vm: VerificationMethod | undefined =
      typeof entry === "string"
        ? (did.verificationMethod ?? []).find((m) => abs(m.id) === abs(entry))
        : entry;
    return multikeyBytes(vm?.publicKeyMultibase);
  });
  return [...KEY_CODECS]
    .filter(([, [a, b]]) => keys.some((k) => k?.[0] === a && k[1] === b))
    .map(([suite]) => suite);
}

/** The bytes of a multikey, base58btc (`z`) or base64url (`u`). */
function multikeyBytes(text: string | undefined): Uint8Array | undefined {
  if (text === undefined) return undefined;
  // The longest key, ML-DSA-87's, is 2,592 bytes.
  if (text.length > 4000) throw new Error("a multikey is too long");
  if (text.startsWith("u")) return base64urlnopad.decode(text.slice(1));
  if (text.startsWith("z")) return base58.decode(text.slice(1));
  throw new Error("a multikey is neither base58btc nor base64url");
}
