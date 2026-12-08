import { describe, expect, it } from "vitest";
import { MAX_FILES, MAX_FILE_BYTES, pickFiles } from "./limits";

const f = (name: string, size = 10, modified = 1) => {
  const file = new File([new Uint8Array(size)], name, { lastModified: modified });
  return file;
};

describe("pickFiles", () => {
  it("accepts .eml files case-insensitively", () => {
    const { accepted, rejected } = pickFiles([], [f("a.eml"), f("B.EML")]);
    expect(accepted).toHaveLength(2);
    expect(rejected).toEqual([]);
  });

  it("rejects wrong extension, empty and oversized files with a reason", () => {
    const { accepted, rejected } = pickFiles([], [f("a.txt"), f("empty.eml", 0), f("big.eml", MAX_FILE_BYTES + 1), f("ok.eml")]);
    expect(accepted.map((x) => x.name)).toEqual(["ok.eml"]);
    expect(rejected.map((r) => r.name)).toEqual(["a.txt", "empty.eml", "big.eml"]);
    expect(rejected.every((r) => r.reason.length > 0)).toBe(true);
  });

  it("accepts a file of exactly the maximum size", () => {
    expect(pickFiles([], [f("edge.eml", MAX_FILE_BYTES)]).accepted).toHaveLength(1);
  });

  it("rejects duplicates, including against already selected files", () => {
    const first = f("a.eml", 10, 5);
    const { accepted, rejected } = pickFiles([first], [f("a.eml", 10, 5), f("a.eml", 10, 5), f("a.eml", 11, 5)]);
    expect(accepted).toHaveLength(1); // same name but different size is a different file
    expect(rejected).toHaveLength(2);
  });

  it(`caps the total at ${MAX_FILES}, counting existing selections`, () => {
    const existing = Array.from({ length: MAX_FILES - 1 }, (_, i) => f(`e${i}.eml`));
    const { accepted, rejected } = pickFiles(existing, [f("x.eml"), f("y.eml")]);
    expect(accepted.map((x) => x.name)).toEqual(["x.eml"]);
    expect(rejected[0].reason).toContain(String(MAX_FILES));
  });
});
