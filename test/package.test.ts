// The package must hold what the source builds to, not what an earlier build left behind.
import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));

it("packs a fresh build, and nothing an earlier build left behind", () => {
  const work = mkdtempSync(join(tmpdir(), "rp-sdk-pack-"));
  try {
    const copy = join(work, "copy");
    mkdirSync(join(copy, "dist"), { recursive: true });
    for (const name of ["package.json", "tsconfig.json", "src"]) {
      cpSync(join(root, name), join(copy, name), { recursive: true });
    }
    symlinkSync(join(root, "node_modules"), join(copy, "node_modules"), "dir");
    writeFileSync(join(copy, "dist", "index.js"), "// outdated\n");
    writeFileSync(join(copy, "dist", "removed.js"), "// outdated\n");

    execFileSync("npm", ["pack", "--offline", "--pack-destination", work], {
      cwd: copy,
      stdio: "pipe",
    });
    const { version } = JSON.parse(
      readFileSync(join(copy, "package.json"), "utf8"),
    );
    execFileSync("tar", [
      "-xzf",
      join(work, `openvtc-rp-sdk-${version}.tgz`),
      "-C",
      work,
    ]);

    const packed = join(work, "package", "dist");
    expect(readFileSync(join(packed, "index.js"), "utf8")).not.toContain(
      "outdated",
    );
    expect(existsSync(join(packed, "browser.js"))).toBe(true);
    expect(existsSync(join(packed, "removed.js"))).toBe(false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}, 60_000);
