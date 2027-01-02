// The package must hold what the source builds to, not what an earlier build left behind.
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));

/** Every file below `dir`, by its path there. */
const filesIn = (dir: string): Record<string, string> =>
  Object.fromEntries(
    readdirSync(dir, { recursive: true, encoding: "utf8" })
      .sort()
      .filter((name) => statSync(join(dir, name)).isFile())
      .map((name) => [name, readFileSync(join(dir, name), "utf8")]),
  );

it("packs exactly what the source builds to", () => {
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

    const run = (command: string, args: string[]) =>
      execFileSync(command, args, { cwd: copy, stdio: "pipe" });
    run("npm", ["pack", "--offline", "--pack-destination", work]);
    const manifest = readFileSync(join(root, "package.json"), "utf8");
    const { version } = JSON.parse(manifest);
    run("tar", [
      "-xzf",
      join(work, `openvtc-rp-sdk-${version}.tgz`),
      "-C",
      work,
    ]);

    // Beside `dist`, so that the source maps name the same paths.
    const tsc = join("node_modules", "typescript", "bin", "tsc");
    run(process.execPath, [tsc, "-p", "tsconfig.json", "--outDir", "built"]);

    const packed = join(work, "package");
    const built = filesIn(join(copy, "built"));
    expect(Object.keys(built)).toContain("browser.js");
    expect(filesIn(join(packed, "dist"))).toEqual(built);
    expect(filesIn(join(packed, "src"))).toEqual(filesIn(join(root, "src")));
    expect(readFileSync(join(packed, "package.json"), "utf8")).toBe(manifest);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}, 60_000);
