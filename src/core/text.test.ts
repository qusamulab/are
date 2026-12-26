import { describe, expect, it } from "vitest";
import { errorMessage, globToRegExp } from "./text.js";

describe("text helpers", () => {
  it("reads the message of errors and of anything else thrown", () => {
    expect(errorMessage(new Error("boom"))).toBe("boom");
    expect(errorMessage("plain")).toBe("plain");
  });
  it("treats only `*` as special in globs, and anchors both ends", () => {
    expect(globToRegExp("*.example.com").test("api.example.com")).toBe(true);
    expect(globToRegExp("*.example.com").test("api.example.com.evil")).toBe(false);
    expect(globToRegExp("a.b").test("axb")).toBe(false);
    expect(globToRegExp("API.*", "i").test("api.x")).toBe(true);
  });
});
