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
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { base64urlnopad } from "@scure/base";

import { base58Length, decodeBase58 } from "./base58.js";
import { JcsLimitExceededError } from "./jcs.js";
import { didKeyVerificationMethod } from "./oob/did-key.js";
import {
  ed25519KeyOf,
  relationshipMethod,
  type DidDocument,
  type DidDocumentResolver,
  type VerificationMethod,
  type VerificationRelationship,
} from "./oob/did-document.js";
import { jcsHashInput } from "./proof.js";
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

/** How a proof of one cryptosuite is written and checked. */
interface Suite {
  /** The multicodec prefix of its key. */
  codec: readonly [number, number];
  keyBytes: number;
  /** The multibase of `proofValue`: base58btc (`z`) or base64url (`u`). */
  base: "z" | "u";
  digest: (data: Uint8Array) => Uint8Array;
  signatureBytes: number;
  verify: (sig: Uint8Array, input: Uint8Array, key: Uint8Array) => boolean;
}

/** The suites this SDK verifies. */
const SUITES: ReadonlyMap<string, Suite> = new Map<string, Suite>([
  [
    ED25519,
    {
      codec: [0xed, 0x01],
      keyBytes: 32,
      base: "z",
      digest: sha256,
      signatureBytes: 64,
      verify: (sig, input, key) => ed25519.verify(sig, input, key),
    },
  ],
  [
    "mldsa44-jcs-2024",
    {
      codec: [0x90, 0x24],
      keyBytes: 1312,
      base: "u",
      digest: sha256,
      signatureBytes: 2420,
      verify: (sig, input, key) => ml_dsa44.verify(sig, input, key),
    },
  ],
  [
    "mldsa65-jcs-2024",
    {
      codec: [0x91, 0x24],
      keyBytes: 1952,
      base: "u",
      digest: sha384,
      signatureBytes: 3309,
      verify: (sig, input, key) => ml_dsa65.verify(sig, input, key),
    },
  ],
  [
    "mldsa87-jcs-2024",
    {
      codec: [0x92, 0x24],
      keyBytes: 2592,
      base: "z",
      digest: sha512,
      signatureBytes: 4627,
      verify: (sig, input, key) => ml_dsa87.verify(sig, input, key),
    },
  ],
]);

/**
 * The proofs of `document`, after every check that needs no key. All of them
 * must be of a suite this SDK verifies, for one of `purposes` and by one
 * signer, `signer` where given; none may have been made in the future or have
 * expired; and one must be an Ed25519 proof.
 *
 * With `ed25519Only`, for a caller that has the signer's Ed25519 key and no
 * DID document, a proof of any other suite is one it cannot verify.
 */
export function readProofs(
  document: { proof?: unknown },
  expected: {
    purposes?: readonly string[];
    signer?: string;
    now: number;
    clockSkewSecs?: number;
    ed25519Only?: boolean;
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
    const suite = SUITES.get(p.cryptosuite as string);
    if (
      p.type !== "DataIntegrityProof" ||
      !suite ||
      (expected.ed25519Only && p.cryptosuite !== ED25519)
    ) {
      return fail("unsupported_suite", `${p.type}/${p.cryptosuite}`);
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
    if (
      typeof p.proofValue !== "string" ||
      !p.proofValue.startsWith(suite.base)
    ) {
      const name = suite.base === "z" ? "base58btc" : "base64url";
      fail(
        "proof_invalid",
        `proofValue must be multibase ${name} ('${suite.base}')`,
      );
    }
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

/**
 * Check the signature of `proof` over `document` with `publicKey`, a raw key
 * of the type the proof's suite signs with.
 */
export function checkSignature(
  document: object,
  proof: ReadProof,
  publicKey: Uint8Array,
): void {
  const suite = SUITES.get(proof.cryptosuite);
  if (!suite) return fail("unsupported_suite", proof.cryptosuite);
  let input: Uint8Array;
  try {
    input = jcsHashInput(
      document as Record<string, unknown>,
      proof as unknown as Record<string, unknown>,
      suite.digest,
    );
  } catch (e) {
    if (e instanceof JcsLimitExceededError)
      return fail("document_too_complex", e.message);
    throw e;
  }
  const size = suite.signatureBytes;
  const value = proof.proofValue.slice(1);
  // Base64url is shorter than base58.
  if (value.length > base58Length(size))
    fail("proof_invalid", `signature must be ${size} bytes, got more`);
  let sig: Uint8Array;
  try {
    sig =
      suite.base === "z"
        ? decodeBase58(value, size)
        : base64urlnopad.decode(value);
  } catch {
    return fail("proof_invalid", "proofValue does not decode");
  }
  if (sig.length !== size)
    fail("proof_invalid", `signature must be ${size} bytes, got ${sig.length}`);
  if (!suite.verify(sig, input, publicKey))
    fail("proof_invalid", `${proof.cryptosuite} signature verification failed`);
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
  let did: DidDocument;
  const keys: Uint8Array[] = [];
  try {
    did = await resolver.resolveDidDocument(signer);
    for (const p of proofs) {
      const vm = relationshipMethod(did, signer, p.verificationMethod, purpose);
      keys.push(keyOf(vm, p.cryptosuite));
    }
  } catch (e) {
    return fail("resolver_failed", e instanceof Error ? e.message : String(e));
  }
  proofs.forEach((p, i) => checkSignature(document, p, keys[i]!));

  let required: string[];
  try {
    required = requiredSuites(did, purpose);
  } catch (e) {
    return fail("resolver_failed", e instanceof Error ? e.message : String(e));
  }
  const suites = new Set(proofs.map((p) => p.cryptosuite));
  for (const suite of required) {
    if (!suites.has(suite))
      fail("proof_invalid", `the signer's ${suite} proof is missing`);
  }
}

/** The raw key of `vm`, which must be of the type `cryptosuite` signs with. */
function keyOf(vm: VerificationMethod, cryptosuite: string): Uint8Array {
  if (cryptosuite === ED25519) return ed25519KeyOf(vm);
  const key = multikeyBytes(vm.publicKeyMultibase);
  const suite = SUITES.get(cryptosuite);
  if (
    !key ||
    !suite ||
    !hasCodec(key, suite.codec) ||
    key.length !== 2 + suite.keyBytes
  )
    throw new Error(`${vm.id} is not a key for ${cryptosuite}`);
  return key.slice(2);
}

const hasCodec = (key: Uint8Array, [a, b]: Suite["codec"]): boolean =>
  key[0] === a && key[1] === b;

/** The most keys read from one relationship of a DID document. */
const MAX_LISTED_KEYS = 64;
/** The most of them that may be long, as post-quantum keys are. */
const MAX_LONG_KEYS = 8;
/** A multikey of more characters is long. An Ed25519 or P-256 key has about 50. */
const LONG_KEY_CHARS = 200;

/**
 * The suites a signer that declares the `pq` posture must sign with. A key
 * that is listed more than once is read once.
 *
 * @throws Error for too many keys or long keys, before any is decoded, or an ML-DSA key listed as a JWK, which
 * this SDK cannot read
 */
function requiredSuites(
  did: DidDocument,
  purpose: VerificationRelationship,
): string[] {
  if (did.cryptoPosture !== "pq") return [];
  const abs = (id: string) => (id.startsWith("#") ? did.id + id : id);
  const listed = new Set(
    (did[purpose] ?? []).map((entry) =>
      typeof entry === "string" ? abs(entry) : entry,
    ),
  );
  if (listed.size > MAX_LISTED_KEYS)
    throw new Error(`${did.id} lists more than ${MAX_LISTED_KEYS} keys`);
  const methods = [...listed].map((entry): VerificationMethod | undefined =>
    typeof entry === "string"
      ? (did.verificationMethod ?? []).find((m) => abs(m.id) === entry)
      : entry,
  );
  const long = methods.filter(
    (vm) => (vm?.publicKeyMultibase?.length ?? 0) > LONG_KEY_CHARS,
  );
  if (long.length > MAX_LONG_KEYS)
    throw new Error(
      `${did.id} lists more than ${MAX_LONG_KEYS} keys of over ${LONG_KEY_CHARS} characters`,
    );
  const keys = methods.map((vm) => {
    if (vm?.publicKeyJwk?.kty === "AKP")
      throw new Error(`${vm.id} is an ML-DSA key without publicKeyMultibase`);
    return multikeyBytes(vm?.publicKeyMultibase);
  });
  return [...SUITES]
    .filter(([, { codec }]) => keys.some((k) => k && hasCodec(k, codec)))
    .map(([name]) => name);
}

/** The longest multikey: two bytes for its type and an ML-DSA-87 key. */
const MAX_MULTIKEY_BYTES = 2 + 2592;

/** The bytes of a multikey, base58btc (`z`) or base64url (`u`). */
function multikeyBytes(text: string | undefined): Uint8Array | undefined {
  if (text === undefined) return undefined;
  if (text.length > 1 + base58Length(MAX_MULTIKEY_BYTES))
    throw new Error("a multikey is too long");
  if (text.startsWith("u")) return base64urlnopad.decode(text.slice(1));
  if (text.startsWith("z"))
    return decodeBase58(text.slice(1), MAX_MULTIKEY_BYTES);
  throw new Error("a multikey is neither base58btc nor base64url");
}
