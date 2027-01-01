import assert from "node:assert/strict";
import { test } from "node:test";
import { tooLargeText } from "../src/too-large.ts";

const [AGENT_SIZE, SERVER_ENTRIES] = [1, 2];

test("each limit has its warning, with the date of an earlier list", () => {
  for (const [limit, warning] of [
    [AGENT_SIZE, "The Agent's last list was too large to send (over 1 MiB)."],
    [SERVER_ENTRIES, "The Agent's last list was too large to store (over 20,000 entries)."],
  ]) {
    assert.equal(tooLargeText(limit, undefined), warning);
    assert.equal(tooLargeText(limit, "2026-01-01"), `${warning} This one is from 2026-01-01.`);
    assert.equal(tooLargeText(limit, "an earlier check"), `${warning} This one is from an earlier check.`);
  }
});
