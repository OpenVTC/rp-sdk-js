/**
 * How many keys a DID document may list. The limits, and what counts, are
 * those of `Document::check_key_limits` in `affinidi-did-common`, so this SDK
 * accepts the same documents as the services written in Rust.
 */

import type { DidDocument, VerificationMethod } from "./did-document.js";
import { stripScidSrc } from "./did-scid.js";

/** The most entries of one relationship. One listed twice counts twice. */
const MAX_LISTED_KEYS = 64;
/** The most of them that may name a long key, as post-quantum keys are. */
const MAX_LONG_KEYS = 8;
/** As many methods as the five relationships can list together. */
const MAX_METHODS = 5 * MAX_LISTED_KEYS;
const MAX_LONG_METHODS = 5 * MAX_LONG_KEYS;
/** A key of more characters is long. An Ed25519 or P-256 key has about 50. */
const LONG_KEY_CHARS = 200;

const RELATIONSHIPS = [
  "authentication",
  "assertionMethod",
  "keyAgreement",
  "capabilityInvocation",
  "capabilityDelegation",
] as const;

/**
 * Refuse a document that is over a limit, as a whole: a reader of the rest
 * would miss a key without knowing it. No key is decoded.
 *
 * @throws Error naming the list and its limit
 */
export function checkKeyLimits(doc: DidDocument): void {
  const list = (name: string): unknown[] => {
    const value = (doc as unknown as Record<string, unknown>)[name];
    return Array.isArray(value) ? value : [];
  };
  const check = (name: string, entries: number, max: number, long = "") => {
    if (entries > max)
      throw new Error(`${doc.id} lists more than ${max} ${name} keys${long}`);
  };
  const over = ` of over ${LONG_KEY_CHARS} characters`;
  // The counts first: looking up what an entry names takes longer.
  const methods = list("verificationMethod");
  check("verificationMethod", methods.length, MAX_METHODS);
  for (const name of RELATIONSHIPS)
    check(name, list(name).length, MAX_LISTED_KEYS);
  const longMethods = methods.filter(isLong).length;
  check("verificationMethod", longMethods, MAX_LONG_METHODS, over);
  // The first method with an id is the one a reference names.
  const byId = new Map<string, unknown>();
  const idOf = (id: string) => stripScidSrc(absolute(id, doc.id));
  for (const vm of longMethods > 0 ? methods : []) {
    const id = (vm as Partial<VerificationMethod> | null)?.id;
    if (typeof id === "string" && !byId.has(idOf(id))) byId.set(idOf(id), vm);
  }
  for (const name of RELATIONSHIPS) {
    const long = list(name).filter((entry) =>
      isLong(typeof entry === "string" ? byId.get(idOf(entry)) : entry),
    );
    check(name, long.length, MAX_LONG_KEYS, over);
  }
}

/** Counted in UTF-8, as the Rust library does. */
function isLong(vm: unknown): boolean {
  const { publicKeyMultibase, publicKeyBase58 } = (vm ?? {}) as Record<
    string,
    unknown
  >;
  return [publicKeyMultibase, publicKeyBase58].some(
    (text) =>
      typeof text === "string" &&
      (text.length > LONG_KEY_CHARS ||
        new TextEncoder().encode(text).length > LONG_KEY_CHARS),
  );
}

/** A reference without a scheme is relative to `did`; a bare word is a fragment. */
function absolute(reference: string, did: string): string {
  if (reference === "" || reference.includes(":")) return reference;
  return /^[#?/]/.test(reference)
    ? `${did}${reference}`
    : `${did}#${reference}`;
}
