import assert from "node:assert/strict";
import { test } from "node:test";
import { wingetConfirmText, wingetDisabledReason, wingetFinished, wingetNote, wingetRefused } from "../src/winget.ts";

const [MISSING, TOO_OLD, NEW_ENOUGH] = [1, 2, 3];
const setup = (state, supported) => ({ state, supported, version: state === MISSING ? "" : "1.10.0" });

test("each reported setup has its note, and the button only where Install winget works", () => {
  const unsupported = ": not supported on this Windows version";
  assert.deepEqual(wingetNote(setup(MISSING, true), true), { text: "winget not available on this Endpoint", install: true });
  assert.deepEqual(wingetNote(setup(TOO_OLD, true), false), { text: "winget too old (version 1.10.0)", install: true });
  assert.deepEqual(wingetNote(setup(MISSING, false), true), { text: `winget not available on this Endpoint${unsupported}`, install: false });
  assert.deepEqual(wingetNote(setup(TOO_OLD, false), false), { text: `winget too old (version 1.10.0)${unsupported}`, install: false });
  assert.equal(wingetNote(setup(NEW_ENOUGH, true), false), undefined);
  assert.equal(wingetNote(setup(NEW_ENOUGH, false), false), undefined);
});

test("a failed check says so, and offers Install winget for a too old or unusable winget", () => {
  const UNUSABLE = 4;
  const UNSPECIFIED = 0;
  const F = "The last check for Software updates failed.";
  const unsupported = ": not supported on this Windows version";
  const note = (state, supported, notAvailable = false) => wingetNote({ ...setup(state, supported), checkFailed: true }, notAvailable);
  assert.deepEqual(note(TOO_OLD, true), { text: `winget too old (version 1.10.0). ${F}`, install: true });
  assert.deepEqual(note(TOO_OLD, false), { text: `winget too old (version 1.10.0)${unsupported}. ${F}`, install: false });
  assert.deepEqual(note(UNUSABLE, true), { text: `winget cannot be used on this Endpoint. ${F}`, install: true });
  assert.deepEqual(note(UNUSABLE, false), { text: `winget cannot be used on this Endpoint${unsupported}. ${F}`, install: false });
  for (const supported of [true, false]) {
    assert.deepEqual(note(NEW_ENOUGH, supported), { text: F, install: false });
    assert.deepEqual(note(UNSPECIFIED, supported), { text: F, install: false });
  }
  // A stored "not available" list from before gives way to the newer report.
  assert.deepEqual(note(UNUSABLE, true, true), { text: `winget cannot be used on this Endpoint. ${F}`, install: true });
});

test("an Endpoint that reports no setup shows what it did before", () => {
  assert.deepEqual(wingetNote(undefined, true), { text: "winget not available on this Endpoint", install: false });
  assert.equal(wingetNote(undefined, false), undefined);
});

test("the button is disabled with a reason while the Server would refuse", () => {
  const free = { revoked: false, online: true, softwareRunning: false, updateUnfinished: false };
  assert.equal(wingetDisabledReason(free), "");
  assert.match(wingetDisabledReason({ ...free, revoked: true, online: false }), /revoked/);
  assert.match(wingetDisabledReason({ ...free, online: false }), /Offline/);
  assert.match(wingetDisabledReason({ ...free, softwareRunning: true }), /Software install is running/);
  assert.match(wingetDisabledReason({ ...free, updateUnfinished: true }), /Update Install/);
});

test("the confirmation names the action and the Endpoint", () => {
  assert.equal(wingetConfirmText("PC-7"), "Install winget on PC-7?");
});

test("a record the Server refused is told from one it sent", () => {
  const [RUNNING, FINISHED, SKIPPED_OFFLINE, NOT_AVAILABLE, REJECTED_BUSY] = [1, 2, 3, 4, 5];
  for (const status of [SKIPPED_OFFLINE, NOT_AVAILABLE, REJECTED_BUSY]) assert.equal(wingetRefused(status), true);
  for (const status of [RUNNING, FINISHED]) assert.equal(wingetRefused(status), false);
});

test("an Install winget finishing is noticed once, also when first seen finished", () => {
  const pending = new Set();
  const record = (running, winget = true, id = "a") => [{ id, winget, running }];
  assert.equal(wingetFinished(pending, record(false)), false);
  assert.equal(wingetFinished(pending, record(true)), false);
  assert.equal(wingetFinished(pending, record(false)), true);
  assert.equal(wingetFinished(pending, record(false)), false);
  assert.equal(wingetFinished(pending, [...record(true, false, "b")]), false);
  assert.equal(wingetFinished(pending, record(false, false, "b")), false);
  pending.add("c"); // The id the button's request returned.
  assert.equal(wingetFinished(pending, record(false, true, "c")), true);
});
