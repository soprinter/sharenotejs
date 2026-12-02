// R5-D-09, R5-D-10: the package's version is stated once, and `yarn test` never runs the parity CLI on a stale dist/.
import { readFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(__dirname, "..");
const read = (name: string) => readFileSync(join(ROOT, name), "utf8");

describe("package", () => {
  it("R5-D-09: VERSION, package.json, package-lock.json and the CHANGELOG's latest release agree", () => {
    const version = JSON.parse(read("package.json")).version as string;
    const lock = JSON.parse(read("package-lock.json"));
    expect(read("VERSION").trim()).toBe(version);
    expect(lock.version).toBe(version);
    expect(lock.packages[""].version).toBe(version);
    expect(read("CHANGELOG.md").match(/^## \[(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\]/m)?.[1]).toBe(version);
  });

  it("R5-D-10: yarn test builds first, so the parity CLI runs on dist/ built from src/", () => {
    const scripts = JSON.parse(read("package.json")).scripts as Record<string, string>;
    expect(scripts.pretest).toBe("npm run build");
    expect(scripts.build).toMatch(/^tsup /);
  });
});
