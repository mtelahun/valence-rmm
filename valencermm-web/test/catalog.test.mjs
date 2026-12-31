import assert from "node:assert/strict";
import { test } from "node:test";
import { pickPackage } from "../src/catalog.ts";

test("picking a result fills Install application and keeps Version and Hold", () => {
  const form = { apps: "Old.App, Other.App", version: "1.2", hold: true };
  assert.deepEqual(pickPackage(form, "Git.Git"), { apps: "Git.Git", version: "1.2", hold: true });
});
