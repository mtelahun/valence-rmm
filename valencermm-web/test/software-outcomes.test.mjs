import assert from "node:assert/strict";
import { test } from "node:test";
import { confirmWingetText, summaryText } from "../src/software-outcomes.ts";

const [RUNNING, SKIPPED_OFFLINE, WAITING, AGENT_TOO_OLD] = [1, 3, 8, 9].map((status) => ({ status }));

test("the Install winget confirmation names the Environment and its Endpoints", () => {
  assert.match(confirmWingetText("Prod", 1), /on Prod \(1 Endpoint\)\?/);
  const text = confirmWingetText("Prod", 12);
  assert.match(text, /on Prod \(12 Endpoints\)\?/);
  assert.match(text, /5 Endpoints download at a time; the rest wait/);
});

test("waiting Endpoints are accepted, not sent or skipped; a too-old Agent is skipped", () => {
  assert.equal(summaryText([WAITING, WAITING], 0, 0), "Accepted for 2 Endpoints, each waiting for its turn.");
  assert.equal(
    summaryText([WAITING, AGENT_TOO_OLD, SKIPPED_OFFLINE], 0, 1),
    "Accepted for 1 Endpoint, each waiting for its turn. Skipped 3: 1 Agent too old, 1 skipped (offline), 1 access to the Environment was lost.",
  );
});

test("other requests read as before", () => {
  assert.equal(summaryText([], 0, 0), "No Endpoints.");
  assert.equal(summaryText([RUNNING], 0, 0), "Sent to 1 Endpoint.");
  assert.equal(summaryText([SKIPPED_OFFLINE], 1, 0), "Sent to 0 Endpoints. Skipped 2: 1 skipped (offline), 1 refused (no access or deleted).");
});
