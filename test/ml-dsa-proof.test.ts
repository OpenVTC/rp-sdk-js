// A signer that holds an Ed25519 and an ML-DSA key sends documents with a
// proof by each. Both must hold (SPEC §4.7.4).
import { readFileSync } from "node:fs";

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { base58, base64urlnopad, hex } from "@scure/base";
import { describe, expect, it } from "vitest";

import {
  CONFIRM_RESPONSE_TYPE,
  OOB_TYPES,
  verifyConfirmResponse,
  verifyOobClaim,
  verifyOobIdentify,
  type DidDocument,
} from "../src/index.js";
import { checkSignature, type ReadProof } from "../src/proof-set.js";
import { jcsHashInput } from "../src/proof.js";
import { didKey, MapResolver, SERVICE_DID } from "./oob/helpers.js";

type Doc = Record<string, any>;
type Purpose = "assertionMethod" | "authentication";

const NOW = new Date("2026-12-31T10:00:00Z");
const CREATED = "2026-12-31T10:00:00Z";
const ALICE = "did:webvh:QmAlice:alice.example.org";
const ED = `${ALICE}#key-1`;
const PQ = `${ALICE}#key-5`;
const SEED = new Uint8Array(32).fill(3);

const multibase = (base: string, bytes: Uint8Array) =>
  base + (base === "z" ? base58 : base64urlnopad).encode(bytes);
const multikey = (base: string, codec: number[], key: Uint8Array) =>
  multibase(base, new Uint8Array([...codec, ...key]));
const method = (id: string, publicKeyMultibase: string) => ({
  id,
  type: "Multikey",
  controller: ALICE,
  publicKeyMultibase,
});
const edMethod = method(
  ED,
  multikey("z", [0xed, 0x01], ed25519.getPublicKey(SEED)),
);

const SUITES = [
  {
    cryptosuite: "mldsa44-jcs-2024",
    codec: [0x90, 0x24],
    base: "u",
    digest: sha256,
    scheme: ml_dsa44,
  },
  {
    cryptosuite: "mldsa65-jcs-2024",
    codec: [0x91, 0x24],
    base: "u",
    digest: sha384,
    scheme: ml_dsa65,
  },
  {
    cryptosuite: "mldsa87-jcs-2024",
    codec: [0x92, 0x24],
    base: "z",
    digest: sha512,
    scheme: ml_dsa87,
  },
];

const response: Doc = {
  id: "urn:uuid:1",
  type: CONFIRM_RESPONSE_TYPE,
  issuer: ALICE,
  recipient: SERVICE_DID,
  issuedAt: CREATED,
  payload: { subject: ALICE, challenge: "c", decision: "approved" },
};

function edProof(body: Doc, proofPurpose: Purpose, over: Doc = {}): Doc {
  const config = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    verificationMethod: ED,
    created: CREATED,
    proofPurpose,
    ...over,
  };
  const sig = ed25519.sign(jcsHashInput(body, config, sha256), SEED);
  return { ...config, proofValue: multibase("z", sig) };
}

const outcome = (p: Promise<unknown>): Promise<string> =>
  p.then(
    () => "ok",
    (e: { reason?: string }) => e.reason ?? String(e),
  );

for (const suite of SUITES) {
  describe(suite.cryptosuite, () => {
    const keys = suite.scheme.keygen(SEED);
    const pqProof = (body: Doc, proofPurpose: Purpose, over: Doc = {}): Doc => {
      const config = {
        type: "DataIntegrityProof",
        cryptosuite: suite.cryptosuite,
        verificationMethod: PQ,
        created: CREATED,
        proofPurpose,
        ...over,
      };
      const sig = suite.scheme.sign(
        jcsHashInput(body, config, suite.digest),
        keys.secretKey,
      );
      return { ...config, proofValue: multibase(suite.base, sig) };
    };
    const pqMethod = (base = "u") =>
      method(PQ, multikey(base, suite.codec, keys.publicKey));
    const didDocument: Doc = {
      id: ALICE,
      verificationMethod: [edMethod, pqMethod()],
      authentication: [ED, PQ],
      assertionMethod: [ED, PQ],
    };
    const ed = edProof(response, "assertionMethod");
    const pq = pqProof(response, "assertionMethod");
    const read = (proof: unknown, document = didDocument, body = response) => {
      const resolver = new MapResolver();
      resolver.docs.set(ALICE, document as unknown as DidDocument);
      return outcome(
        verifyConfirmResponse({
          document: { ...body, proof },
          subject: ALICE,
          challenge: "c",
          resolver,
          now: NOW,
        }),
      );
    };

    it("accepts a proof by each key, in either order", async () => {
      expect(await read([ed, pq])).toBe("ok");
      expect(await read([pq, ed])).toBe("ok");
    });

    it("reads the key in either multibase", async () => {
      const z = {
        ...didDocument,
        verificationMethod: [edMethod, pqMethod("z")],
      };
      expect(await read([ed, pq], z)).toBe("ok");
    });

    it("accepts both proofs for authentication", async () => {
      const requestId = "AAAAAAAAAAAAAAAAAAAAAA";
      const approverKey = didKey().did;
      const body = {
        id: "urn:uuid:2",
        type: OOB_TYPES.identify,
        issuer: ALICE,
        recipient: SERVICE_DID,
        issuedAt: CREATED,
        payload: { requestId, approverKey, enteredNumber: "42" },
      };
      const proof = [
        edProof(body, "authentication"),
        pqProof(body, "authentication"),
      ];
      const resolver = new MapResolver();
      resolver.docs.set(ALICE, didDocument as unknown as DidDocument);
      const common = { serviceDid: SERVICE_DID, now: NOW };
      const verified = verifyOobIdentify(
        { ...body, proof },
        { ...common, resolver, requestId, approverKey },
      );
      expect(await outcome(verified)).toBe("ok");
    });

    it("refuses the document for one proof that does not verify", async () => {
      const created = "2026-12-31T09:00:00Z";
      expect(await read([ed, { ...pq, created }])).toBe("proof_invalid");
      expect(await read([{ ...ed, created }, pq])).toBe("proof_invalid");
      const v: string = pq.proofValue;
      const changed =
        v.slice(0, 20) + (v[20] === "A" ? "B" : "A") + v.slice(21);
      expect(await read([ed, { ...pq, proofValue: changed }])).toBe(
        "proof_invalid",
      );
      const body = { ...response, id: "urn:uuid:other" };
      expect(
        await read([edProof(body, "assertionMethod"), pq], didDocument, body),
      ).toBe("proof_invalid");
    });

    it("refuses a proofValue of another length or multibase", async () => {
      const short = multibase(suite.base, new Uint8Array(64));
      const long = pq.proofValue + "A".repeat(200);
      const other = (suite.base === "z" ? "u" : "z") + pq.proofValue.slice(1);
      for (const proofValue of [short, long, other, suite.base + "!"])
        expect(await read([ed, { ...pq, proofValue }])).toBe("proof_invalid");
    });

    it("refuses an ML-DSA proof without an Ed25519 proof", async () => {
      expect(await read(pq)).toBe("unsupported_suite");
      expect(await read([pq])).toBe("unsupported_suite");
    });

    it("needs a key of the suite's type, listed for the purpose", async () => {
      const unlisted = { ...didDocument, assertionMethod: [ED] };
      expect(await read([ed, pq], unlisted)).toBe("resolver_failed");
      const wrongType = {
        ...didDocument,
        verificationMethod: [edMethod, method(PQ, edMethod.publicKeyMultibase)],
      };
      expect(await read([ed, pq], wrongType)).toBe("resolver_failed");
      const short = multikey("u", suite.codec, keys.publicKey.slice(1));
      const wrongLength = {
        ...didDocument,
        verificationMethod: [edMethod, method(PQ, short)],
      };
      expect(await read([ed, pq], wrongLength)).toBe("resolver_failed");
      const byEdKey = pqProof(response, "assertionMethod", {
        verificationMethod: ED,
      });
      expect(await read([ed, byEdKey])).toBe("resolver_failed");
    });

    it("needs the ML-DSA proof of a signer that declares pq", async () => {
      const declared = { ...didDocument, cryptoPosture: "pq" };
      expect(await read([ed, pq], declared)).toBe("ok");
      expect(await read(ed, declared)).toBe("proof_invalid");
      expect(await read(ed)).toBe("ok");
    });

    it("reads up to 64 entries of a list, repeated ones included", async () => {
      const others = (n: number) =>
        Array.from({ length: n }, (_, i) => `${ED}-${i}`);
      const listed = (...more: string[]) => ({
        ...didDocument,
        cryptoPosture: "pq",
        assertionMethod: [ED, PQ, ...more],
      });
      for (const more of [others(63), Array<string>(63).fill(ED)]) {
        expect(await read([ed, pq], listed(...more.slice(1)))).toBe("ok");
        expect(await read([ed, pq], listed(...more))).toBe("resolver_failed");
      }
      const long = Array<string>(8).fill(PQ);
      expect(await read([ed, pq], listed(...long.slice(1)))).toBe("ok");
      expect(await read([ed, pq], listed(...long))).toBe("resolver_failed");
    });

    it("reads up to 8 long keys of a list", async () => {
      const listed = (n: number, characters: number) => {
        const more = Array.from({ length: n }, (_, i) =>
          method(`${ED}-${i}`, "u".padEnd(characters, "A")),
        );
        return {
          ...didDocument,
          cryptoPosture: "pq",
          verificationMethod: [...didDocument.verificationMethod, ...more],
          assertionMethod: [ED, PQ, ...more.map((m) => m.id)],
        };
      };
      expect(await read([ed, pq], listed(7, 201))).toBe("ok");
      expect(await read([ed, pq], listed(8, 201))).toBe("resolver_failed");
      expect(await read([ed, pq], listed(62, 199))).toBe("ok");
    });

    it("refuses a signer that declares pq and lists an ML-DSA key as JWK", async () => {
      const { publicKeyMultibase: _, ...rest } = method(PQ, "");
      const document = {
        ...didDocument,
        verificationMethod: [
          edMethod,
          { ...rest, publicKeyJwk: { kty: "AKP" } },
        ],
        cryptoPosture: "pq",
      };
      expect(await read(ed, document)).toBe("resolver_failed");
    });

    it("refuses an Ed25519 key of more than 60 characters", async () => {
      const long = edMethod.publicKeyMultibase + "1".repeat(13);
      const document = {
        ...didDocument,
        verificationMethod: [
          method(ED, long),
          didDocument.verificationMethod[1]!,
        ],
      };
      expect(await read(ed, document)).toBe("resolver_failed");
    });

    it("is not verified where only an Ed25519 key is known", async () => {
      let resolved = 0;
      const resolver = {
        resolveAuthenticationKey: async () => {
          resolved++;
          return ed25519.getPublicKey(SEED);
        },
      };
      const params = { subject: ALICE, challenge: "c", resolver, now: NOW };
      const verify = (proof: unknown) =>
        outcome(
          verifyConfirmResponse({
            ...params,
            document: { ...response, proof },
          }),
        );
      expect(await verify([ed, pq])).toBe("unsupported_suite");
      expect(resolved).toBe(0);
      expect(await verify([ed])).toBe("ok");

      const key = didKey();
      const claim = {
        id: "urn:uuid:3",
        type: OOB_TYPES.claim,
        issuer: key.did,
        recipient: SERVICE_DID,
        issuedAt: CREATED,
        payload: { requestId: "AAAAAAAAAAAAAAAAAAAAAA" },
      };
      const { verificationMethod } = key.signer;
      const proof = [pqProof(claim, "authentication", { verificationMethod })];
      expect(() =>
        verifyOobClaim(
          { ...claim, proof },
          { serviceDid: SERVICE_DID, now: NOW },
        ),
      ).toThrow(expect.objectContaining({ reason: "unsupported_suite" }));
    });
  });
}

describe("the signed examples of W3C Quantum-Resistant Cryptosuites", () => {
  for (const name of ["mldsa44", "mldsa65"]) {
    it(`${name}-jcs-2024 verifies`, () => {
      const file = `./vectors/quantum-resistant/signed-${name}-jcs-2024.json`;
      const document = JSON.parse(
        readFileSync(new URL(file, import.meta.url), "utf8"),
      ) as { proof: ReadProof };
      const { proof } = document;
      const key = base64urlnopad
        .decode(
          proof.verificationMethod.split("#")[0]!.slice("did:key:u".length),
        )
        .slice(2);
      expect(() => checkSignature(document, proof, key)).not.toThrow();
      expect(() =>
        checkSignature({ ...document, name: "changed" }, proof, key),
      ).toThrow(/signature verification failed/);
    });
  }
});

describe("a proof made by the Rust library that signs for a VTA", () => {
  it("mldsa87-jcs-2024 verifies", () => {
    const file = "./vectors/tdk/mldsa87-jcs-2024.json";
    const made = JSON.parse(
      readFileSync(new URL(file, import.meta.url), "utf8"),
    ) as { seed_hex: string; document: Doc; expected_proof: ReadProof };
    const { document, expected_proof: proof } = made;
    const { publicKey } = ml_dsa87.keygen(hex.decode(made.seed_hex));
    expect(() => checkSignature(document, proof, publicKey)).not.toThrow();
    expect(() =>
      checkSignature({ ...document, name: "changed" }, proof, publicKey),
    ).toThrow(/signature verification failed/);
  });
});
