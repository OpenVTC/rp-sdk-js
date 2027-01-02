// The same DID documents are accepted as by affinidi-did-common.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { resolveRelationshipKey, type DidDocument } from "../src/index.js";
import { checkKeyLimits } from "../src/oob/key-limits.js";
import { cases } from "./fixtures/key-limits/cases.js";
import { makeDid, MapResolver } from "./oob/helpers.js";

const verdicts = JSON.parse(
  readFileSync(
    new URL("./fixtures/key-limits/rust-verdicts.json", import.meta.url),
    "utf8",
  ),
) as { name: string; sha256: string; rust: unknown }[];

function verdict(document: unknown): unknown {
  try {
    checkKeyLimits(document as DidDocument);
    return "accepted";
  } catch (e) {
    const [, max, list, long] = (e as Error).message.match(
      / lists more than (\d+) (\w+) keys( of over 200 characters)?$/,
    )!;
    return { list, long: long !== undefined, max: Number(max) };
  }
}

describe("the limits for the number of keys", () => {
  it("are tested with the documents the Rust library answered for", () => {
    const hash = (document: unknown) =>
      createHash("sha256").update(JSON.stringify(document)).digest("hex");
    expect(cases.map((c) => [c.name, hash(c.document)])).toEqual(
      verdicts.map((v) => [v.name, v.sha256]),
    );
  });

  it.each(cases.map((c, i) => [c.name, c, verdicts[i]!.rust] as const))(
    "as in Rust: %s",
    (_, { document }, rust) => expect(verdict(document)).toEqual(rust),
  );

  it("hold for a signer's whole document, in any posture", async () => {
    const alice = makeDid("did:webvh:QmAlice:alice.example.org");
    const resolver = new MapResolver();
    const { verificationMethod } = alice.auth;
    const key = () =>
      resolveRelationshipKey(
        resolver,
        alice.did,
        verificationMethod,
        "authentication",
      );
    const listing = (n: number) => ({
      ...alice.document,
      keyAgreement: Array<string>(n).fill(verificationMethod),
    });
    resolver.docs.set(alice.did, listing(64));
    expect(await key()).toHaveLength(32);
    resolver.docs.set(alice.did, listing(65));
    await expect(key()).rejects.toThrow(/more than 64 keyAgreement keys/);
  });
});
