// A document may carry one proof or a list of them (SPEC §4.7.4). Every one
// must hold, whichever of the SDK's verifiers reads it.
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58, base64urlnopad } from "@scure/base";
import { describe, expect, it } from "vitest";

import {
  CONFIRM_RESPONSE_TYPE,
  eddsaJcsHashInput,
  OOB_TYPES,
  verifyConfirmResponse,
  verifyOobClaim,
  verifyOobIdentify,
  type DidDocument,
} from "../src/index.js";
import { didKey, makeDid, MapResolver, SERVICE_DID } from "./oob/helpers.js";

const NOW = new Date("2026-12-31T10:00:00Z");
const CREATED = "2026-12-31T10:00:00Z";
const RID = "AAAAAAAAAAAAAAAAAAAAAA";
const ALICE = "did:webvh:QmAlice:alice.example.org";

/** Two Ed25519 keys of Alice's, and a third listed only for the other purpose. */
const secrets = [1, 2, 3].map((n) => new Uint8Array(32).fill(n));
const ids = ["key-1", "key-2", "key-3"].map((k) => `${ALICE}#${k}`);
const multikey = (codec: number[], key: Uint8Array) =>
  `z${base58.encode(new Uint8Array([...codec, ...key]))}`;
const methods = secrets.map((s, i) => ({
  id: ids[i]!,
  type: "Multikey",
  controller: ALICE,
  publicKeyMultibase: multikey([0xed, 0x01], ed25519.getPublicKey(s)),
}));

type Doc = Record<string, any>;

function prove(doc: Doc, key: number, purpose: string, over: Doc = {}): Doc {
  const { proof: _p, ...body } = doc;
  const config: Doc = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    verificationMethod: ids[key],
    created: CREATED,
    proofPurpose: purpose,
    ...over,
  };
  const sig = ed25519.sign(eddsaJcsHashInput(body, config), secrets[key]!);
  return { ...config, proofValue: `z${base58.encode(sig)}` };
}

const approverKey = didKey().did;

/** The two verifiers that read a DID document, with the purpose each asks for. */
const READERS = [
  {
    name: "verifyConfirmResponse",
    purpose: "assertionMethod",
    other: "authentication",
    body: {
      id: "urn:uuid:1",
      type: CONFIRM_RESPONSE_TYPE,
      issuer: ALICE,
      recipient: SERVICE_DID,
      issuedAt: CREATED,
      payload: { subject: ALICE, challenge: "c", decision: "approved" },
    },
    signerReason: "subject_mismatch",
    read: (document: unknown, resolver: MapResolver) =>
      verifyConfirmResponse({
        document,
        subject: ALICE,
        challenge: "c",
        resolver,
        now: NOW,
      }),
  },
  {
    name: "verifyOobIdentify",
    purpose: "authentication",
    other: "assertionMethod",
    body: {
      id: "urn:uuid:2",
      type: OOB_TYPES.identify,
      issuer: ALICE,
      recipient: SERVICE_DID,
      issuedAt: CREATED,
      payload: { requestId: RID, approverKey, enteredNumber: "42" },
    },
    signerReason: "issuer_mismatch",
    read: (document: unknown, resolver: MapResolver) =>
      verifyOobIdentify(document, {
        serviceDid: SERVICE_DID,
        now: NOW,
        resolver,
        requestId: RID,
        approverKey,
      }),
  },
] as const;

for (const r of READERS) {
  describe(`${r.name}: proof sets`, () => {
    const didDocument = {
      id: ALICE,
      verificationMethod: methods,
      [r.purpose]: [ids[0], ids[1]],
      [r.other]: [ids[2]],
    } as unknown as DidDocument;
    const body: Doc = r.body;
    const p = (key: number, over: Doc = {}) =>
      prove(body, key, r.purpose, over);
    const read = async (proof: unknown, document: Doc = didDocument) => {
      const resolver = new MapResolver();
      resolver.docs.set(ALICE, document as DidDocument);
      const reason = await r.read({ ...body, proof }, resolver).then(
        () => "ok",
        (e: { reason?: string }) => e.reason ?? String(e),
      );
      return { reason, resolved: resolver.calls.length };
    };
    const reason = async (proof: unknown, document?: Doc) =>
      (await read(proof, document)).reason;

    it("accepts one proof or a list, and resolves the DID once", async () => {
      expect(await read(p(0))).toEqual({ reason: "ok", resolved: 1 });
      expect(await read([p(0)])).toEqual({ reason: "ok", resolved: 1 });
      expect(await read([p(1), p(0)])).toEqual({ reason: "ok", resolved: 1 });
    });

    it("refuses the document for one proof that does not hold", async () => {
      const bad = { ...p(1), created: "2026-12-31T09:00:00Z" };
      expect(await reason([p(0), bad])).toBe("proof_invalid");
      expect(await reason([bad, p(0)])).toBe("proof_invalid");
    });

    it("refuses a malformed list, before a DID is resolved", async () => {
      const cases: [string, unknown][] = [
        ["no_proof", []],
        ["proof_invalid", [p(0), null]],
        ["proof_invalid", Array.from({ length: 9 }, () => p(0))],
        ["proof_invalid", [p(0), p(1, { previousProof: "urn:uuid:p" })]],
        ["unsupported_suite", [p(0), p(1, { cryptosuite: "new-2030" })]],
        ["wrong_proof_purpose", [p(0), p(1, { proofPurpose: r.other })]],
      ];
      for (const [want, proof] of cases)
        expect(await read(proof)).toEqual({ reason: want, resolved: 0 });
    });

    it("refuses a proof by anyone else, before a DID is resolved", async () => {
      const other = makeDid("did:webvh:QmMallory:mallory.example.org").auth;
      const foreign = p(1, { verificationMethod: other.verificationMethod });
      for (const proof of [foreign, [p(0), foreign]])
        expect(await read(proof)).toEqual({
          reason: r.signerReason,
          resolved: 0,
        });
    });

    it("needs the key listed for the purpose the proof states", async () => {
      expect(await reason(p(2))).toBe("resolver_failed");
      expect(await reason([p(0), p(2)])).toBe("resolver_failed");
    });

    it("refuses a proof made in the future, or expired", async () => {
      expect(await reason(p(0, { created: "2026-12-31T10:01:00Z" }))).toBe(
        "ok",
      );
      expect(await reason(p(0, { expires: "2026-12-31T10:00:01Z" }))).toBe(
        "ok",
      );
      for (const over of [
        { created: "2026-12-31T10:01:01Z" },
        { created: "2026-12-31T10:00:00" },
        { expires: CREATED },
        { expires: "2026-12-31T09:59:59Z" },
        { expires: "never" },
      ])
        expect(await reason(p(0, over))).toBe("proof_invalid");
    });

    it("holds a signer that declares the pq posture to its ML-DSA keys", async () => {
      const key = new Uint8Array([0x91, 0x24, ...new Uint8Array(1952)]);
      const mlDsa = {
        id: `${ALICE}#pq`,
        type: "Multikey",
        controller: ALICE,
        publicKeyMultibase: `u${base64urlnopad.encode(key)}`,
      };
      const hybrid: Doc = {
        ...didDocument,
        verificationMethod: [...methods, mlDsa],
        [r.purpose]: [ids[0], "#pq"],
      };
      expect(await reason(p(0), hybrid)).toBe("ok");
      const pq = { ...hybrid, cryptoPosture: "pq" };
      expect(await reason(p(0), pq)).toBe("proof_invalid");
      const embedded = { ...pq, [r.purpose]: [ids[0], mlDsa] };
      expect(await reason(p(0), embedded)).toBe("proof_invalid");
      const none = { ...pq, [r.purpose]: [ids[0]] };
      expect(await reason(p(0), none)).toBe("ok");
    });
  });
}

describe("verifyOobClaim: proof sets", () => {
  it("accepts a list by the did:key, and refuses one bad member", () => {
    const secret = secrets[0]!;
    const did = `did:key:${methods[0]!.publicKeyMultibase}`;
    const verificationMethod = `${did}#${methods[0]!.publicKeyMultibase}`;
    expect(ed25519.getPublicKey(secret)).toHaveLength(32);
    const body = {
      id: "urn:uuid:3",
      type: OOB_TYPES.claim,
      issuer: did,
      recipient: SERVICE_DID,
      issuedAt: CREATED,
      parentThreadId: RID,
      payload: { requestId: RID },
    };
    const proof = prove(body, 0, "authentication", { verificationMethod });
    const read = (list: unknown[]) =>
      verifyOobClaim(
        { ...body, proof: list },
        { serviceDid: SERVICE_DID, now: NOW },
      );
    expect(read([proof]).approverKey).toBe(did);
    expect(() =>
      read([proof, { ...proof, created: "2026-12-31T09:00:00Z" }]),
    ).toThrow(/signature verification failed/);
  });
});
