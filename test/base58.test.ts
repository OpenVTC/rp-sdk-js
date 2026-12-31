import { base58 } from "@scure/base";
import { describe, expect, it } from "vitest";

import { base58Length, decodeBase58 } from "../src/base58.js";
import { ed25519KeyOf } from "../src/oob/did-document.js";
import { KeyResolver, contextDigestsEqual } from "../src/index.js";

// Bytes of every value, the same in each run.
const bytes = (length: number, seed = 7) =>
  Uint8Array.from({ length }, (_, i) => ((i + seed) * 2654435761) >>> 24);

describe("decodeBase58", () => {
  it("reads what @scure/base writes", () => {
    for (let n = 0; n <= 70; n++) {
      const value = bytes(n, n);
      expect(decodeBase58(base58.encode(value), n)).toEqual(value);
      const zeros = new Uint8Array([0, 0, ...value]);
      expect(decodeBase58(base58.encode(zeros), n + 2)).toEqual(zeros);
    }
    expect(decodeBase58("11", 2)).toEqual(new Uint8Array(2));
  });

  // Ed25519 multikey, ML-DSA-87 multikey, ML-DSA-87 signature.
  for (const size of [34, 2594, 4627]) {
    it(`reads the longest value of ${size} bytes, and nothing longer`, () => {
      const largest = "z".repeat(base58Length(size) - 1);
      expect(decodeBase58(largest, size).length).toBeLessThanOrEqual(size);
      const limit = "2" + largest;
      expect(limit.length).toBe(base58Length(size));
      expect(() => decodeBase58(limit, size)).not.toThrow();
      expect(() => decodeBase58(limit + "2", size)).toThrow(/too long/);
    });
  }

  it("refuses a character that is not base58", () => {
    for (const text of ["0", "O", "I", "l", "a b", "é"])
      expect(() => decodeBase58(text, 100)).toThrow(/not a base58/);
  });
});

it("a long value is refused at once, wherever one is read", async () => {
  const long = "z" + "z".repeat(1_000_000);
  const start = performance.now();
  await expect(
    new KeyResolver().resolveAuthenticationKey(`did:key:${long}`),
  ).rejects.toThrow(/too long/);
  expect(() =>
    ed25519KeyOf({
      id: "#1",
      type: "Multikey",
      controller: "",
      publicKeyMultibase: long,
    }),
  ).toThrow(/too long/);
  expect(contextDigestsEqual(long, long)).toBe(false);
  expect(performance.now() - start).toBeLessThan(200);
});
