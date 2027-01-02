// The built Console Takeover page with noVNC in headless Chrome, and what the Endpoint and
// Environment pages show for takeovers, against `stand-in`.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const manifest = fileURLToPath(new URL("stand-in/Cargo.toml", import.meta.url));
const dist = new URL("../dist/", import.meta.url);
const [AVAILABLE, OFFLINE, AGENT_TOO_OLD, OS_UNSUPPORTED] = [1, 2, 3, 4];
/** The two colours of the stand-in's picture, as red, green and blue. */
const [GREEN, RED] = [[0, 160, 80], [200, 40, 40]];

let binary;
let browser;

before(async () => {
  const built = execFileSync("cargo", ["build", "--message-format=json", "--manifest-path", manifest], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 28 });
  binary = built.trim().split("\n").map((line) => JSON.parse(line)).find((m) => m.executable && m.target.name === "private-desktop-stand-in").executable;
  browser = await chromium.launch({ channel: "chrome" });
});

after(() => browser?.close());

/** Opens a page on a new stand-in whose calls answer as `scenario` says. */
async function open(t, path, scenario = {}) {
  const standIn = spawn(binary, ["account", "password"], { stdio: ["ignore", "pipe", "inherit"] });
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  t.after(async () => {
    await context.close();
    standIn.kill();
  });
  const [address] = await once(createInterface(standIn.stdout), "line");
  const answer = (s) => context.request.post(`${address}/scenario`, { data: JSON.stringify(s) });
  await answer(scenario);
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.stack));
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.addInitScript(() => {
    window.violations = [];
    addEventListener("securitypolicyviolation", (e) => window.violations.push(`${e.violatedDirective} ${e.blockedURI}`));
    window.clipboardCalls = [];
    for (const name of ["read", "readText", "write", "writeText"]) {
      const native = Clipboard.prototype[name];
      Clipboard.prototype[name] = function (...args) {
        window.clipboardCalls.push(name);
        return native.apply(this, args);
      };
    }
    window.sockets = 0;
    window.WebSocket = class extends WebSocket {
      constructor(...args) {
        super(...args);
        window.sockets++;
      }
    };
  });
  const response = await page.goto(`${address}/${path}`);
  return {
    policy: response.headers()["content-security-policy"],
    scenario: answer,
    page,
    errors,
    received: async () => (await context.request.get(`${address}/received`)).json(),
    say: (message) => context.request.post(`${address}/say`, { data: JSON.stringify(message) }),
  };
}

async function until(check, what) {
  for (let i = 0; i < 100; i++) {
    if (await check()) return;
    await new Promise((done) => setTimeout(done, 100));
  }
  assert.fail(`never: ${what}`);
}

const shows = (page, text) => page.getByRole("status").filter({ hasText: text }).waitFor({ timeout: 20_000 });
const button = (page, name) => page.getByRole("button", { name, exact: true });
const pixel = (page, x, y) => page.evaluate(([x, y]) => [...document.querySelector(".screen canvas").getContext("2d").getImageData(x, y, 1, 1).data.slice(0, 3)], [x, y]);
const near = (got, wanted) => got.every((v, i) => Math.abs(v - wanted[i]) < 20);
/** Whether leaving the page now would ask first. */
const asksBeforeLeaving = (page) => page.evaluate(() => !dispatchEvent(new Event("beforeunload", { cancelable: true })));

/** A takeover page with a takeover open and its picture drawn. */
async function takeover(t, scenario) {
  const opened = await open(t, "console-takeover.html#endpoint", scenario);
  const { page, say, received } = opened;
  await button(page, "Ask and start").click();
  await until(async () => (await received()).takeover.sockets === 1, "the socket");
  await say({ type: "started", user: "WS-01\\sam" });
  await until(async () => near(await pixel(page, 16, 16), GREEN), "the picture");
  return opened;
}

const state = (over) => ({ type: "state", monitors: 1, monitor: 0, pause: "none", admin_window: false, ...over });

test("the Endpoint page offers a takeover, or says why not", async (t) => {
  for (const [consoleTakeover, reason] of [
    [AVAILABLE, ""],
    [OFFLINE, "Offline"],
    [AGENT_TOO_OLD, "Update the Agent to use Console Takeover"],
    [OS_UNSUPPORTED, "Windows only"],
  ]) {
    const { page } = await open(t, "index.html#/endpoints/endpoint", { consoleTakeover });
    const offer = button(page, "Take over screen");
    await offer.waitFor();
    assert.equal(await offer.isDisabled(), reason !== "", reason);
    if (reason) assert.equal(await page.locator(`#${await offer.getAttribute("aria-describedby")}`).textContent(), reason);
    const names = await page.locator(".toolbar .actions button").allTextContents();
    assert.equal(names[names.indexOf("Remote shell") + 1], "Take over screen");
  }
});

test("the Endpoint page names all that are Offline as a list", async (t) => {
  const { page } = await open(t, "index.html#/endpoints/endpoint", { consoleTakeover: OFFLINE, privateDesktop: OFFLINE });
  await page.getByText("Remote shell, Take over screen and Private desktop: Offline").waitFor();
});

test("the Endpoint page says whether a takeover asks first", async (t) => {
  for (const [scenario, text] of [
    [{ takeoverPrompts: true }, "A Console Takeover asks the person at the screen first: the Environment asks for it."],
    [{ takeoverPrompts: true, alwaysPrompt: true }, "A Console Takeover asks the person at the screen first."],
    [{ takeoverPrompts: false }, "A Console Takeover does not ask: the person at the screen is only told."],
  ]) {
    const { page } = await open(t, "index.html#/endpoints/endpoint", scenario);
    await page.locator("#always-prompt").filter({ hasText: text }).waitFor();
  }
});

test("turning the Environment's takeover Prompt off asks an Admin first", async (t) => {
  const { page, received } = await open(t, "index.html#/environments/environment/overview");
  const box = page.getByRole("checkbox", { name: "Ask the person before a Console Takeover" });
  await box.uncheck();
  const save = page.locator("form", { has: box }).getByRole("button", { name: "Save" });
  let question;
  page.once("dialog", (d) => {
    question = d.message();
    void d.dismiss();
  });
  await save.click();
  assert.match(question, /no longer be asked, only told.*law or an agreement with staff/);
  assert.deepEqual((await received()).prompts, []);
  page.once("dialog", (d) => void d.accept());
  await save.click();
  await until(async () => (await received()).prompts.length === 1, "the call");
  assert.deepEqual((await received()).prompts[0], { remoteShell: null, consoleTakeover: false, privateDesktop: null });
});

test("saving sends only what the Admin changed, so an out-of-date page turns nothing off", async (t) => {
  // The page shows the takeover Prompt off; another Admin turns it on after it has loaded.
  const { page, received, scenario } = await open(t, "index.html#/environments/environment/overview", { environmentPrompt: false });
  const takeover = page.getByRole("checkbox", { name: "Ask the person before a Console Takeover" });
  const shell = page.getByRole("checkbox", { name: "Ask the person before a Remote Shell starts" });
  const save = page.locator("form", { has: takeover }).getByRole("button", { name: "Save" });
  await takeover.waitFor();
  await scenario({ environmentPrompt: true });
  const asked = [];
  page.on("dialog", (d) => {
    asked.push(d.message());
    void d.accept();
  });
  await takeover.check();
  await takeover.uncheck();
  await shell.uncheck();
  await save.click();
  await until(async () => (await received()).prompts.length === 1, "the call");
  assert.deepEqual((await received()).prompts[0], { remoteShell: false, consoleTakeover: null, privateDesktop: null });
  // The page has caught up, and the next save leaves it alone too.
  await until(() => takeover.isChecked(), "the reload");
  await save.click();
  await until(async () => (await received()).prompts.length === 2, "the call");
  assert.equal((await received()).prompts[1].consoleTakeover, null);
  assert.deepEqual(asked, []);
});

test("an Admin can turn the Environment's Private Desktop Prompt on", async (t) => {
  const { page, received } = await open(t, "index.html#/environments/environment/overview");
  const box = page.getByRole("checkbox", { name: "Ask the person before a Private Desktop starts" });
  await box.check();
  await page.locator("form", { has: box }).getByRole("button", { name: "Save" }).click();
  await until(async () => (await received()).prompts.length === 1, "the call");
  assert.deepEqual((await received()).prompts[0], { remoteShell: null, consoleTakeover: null, privateDesktop: true });
});

test("others see the Environment's takeover Prompt but cannot change it", async (t) => {
  for (const environmentPrompt of [true, false]) {
    const { page } = await open(t, "index.html#/environments/environment/overview", { admin: false, environmentPrompt });
    const box = page.getByRole("checkbox", { name: "Ask the person before a Console Takeover" });
    await box.waitFor();
    assert.equal(await box.isChecked(), environmentPrompt);
    assert.ok(await box.isDisabled());
  }
});

test("nothing starts on load, and the page says what will happen", async (t) => {
  for (const [takeoverPrompts, label, asked] of [
    [true, "Ask and start", "is asked first"],
    [false, "Start", "is not asked, only told"],
  ]) {
    const { page, received } = await open(t, "console-takeover.html#endpoint", { takeoverPrompts });
    await page.getByRole("heading", { name: "Console Takeover: WS-01 in Head office" }).waitFor();
    await button(page, label).waitFor();
    await shows(page, "Not started.");
    for (const text of [asked, "banner with your username", "Nothing seen or done is recorded", "Audit log keeps who opened it"]) await page.getByText(text).waitFor();
    // The limits and the credit.
    for (const text of ["running as administrator ignores your input", "UAC", "credential dialogs", "use Commands, a Remote Shell or a Private Desktop", "noVNC 1.7.0, under the MPL-2.0 licence"])
      await page.getByText(text).waitFor();
    assert.equal(await page.getByRole("link", { name: "source code" }).getAttribute("href"), "https://github.com/novnc/noVNC");
    assert.equal(await asksBeforeLeaving(page), false);
    assert.ok(!(await received()).calls.includes("StartConsoleTakeover"));
    assert.equal(await page.evaluate(() => window.sockets), 0);
  }
});

test("each state is shown in words, and leaving asks only during a takeover", async (t) => {
  const { page, say, received } = await open(t, "console-takeover.html#endpoint");
  const starting = async (sockets) => {
    await button(page, "Ask and start").click();
    await until(async () => (await received()).takeover.sockets === sockets, "the socket");
  };
  const reasons = {
    closed: "You ended the takeover.",
    stopped: "The person at the computer stopped it.",
    refused: "said no.",
    no_answer: "answered within 30 seconds.",
    nobody_at_screen: "Nobody is signed in",
    person_left: "signed out or switched user",
    idle: "for 30 minutes.",
    notice_failed: "could not show the banner",
    start_failed: "did not start the takeover.",
    endpoint_lost: "connection to the Endpoint was lost.",
    connection_lost: "connection to the Server was lost.",
    access_lost: "no longer have access",
    input_overflow: "More was typed",
    bad_message: "did not accept a message",
    something_new: "The takeover ended.",
  };
  let sockets = 0;
  for (const [reason, text] of Object.entries(reasons)) {
    await starting(++sockets);
    await say({ type: "asking" });
    await shows(page, "to agree, for up to 30 seconds.");
    assert.ok(await asksBeforeLeaving(page));
    await say({ type: "ended", reason });
    await shows(page, text);
    await shows(page, "Ended.");
    // The listener goes in an effect cleanup, which can run just after the text shows.
    await until(async () => !(await asksBeforeLeaving(page)), "leaving without being asked");
  }
  // Nothing went to the computer while waiting for the person.
  assert.equal((await received()).takeover.early, 0);

  await starting(++sockets);
  await shows(page, "Connecting…");
  assert.ok(await asksBeforeLeaving(page));
  await button(page, "Cancel").click();
  await shows(page, "You ended the takeover.");

  await starting(++sockets);
  await say({ type: "asking" });
  await button(page, "Cancel").click();
  await shows(page, "You ended the takeover.");
  assert.deepEqual((await received()).takeover.texts, ['{"type":"end"}', '{"type":"end"}']);
});

test("the focus is never lost with the button that had it", async (t) => {
  const { page, say, received } = await open(t, "console-takeover.html#endpoint");
  const focused = () => page.evaluate(() => document.activeElement.getAttribute("role") ?? document.activeElement.textContent);
  await button(page, "Ask and start").focus();
  await page.keyboard.press("Enter");
  await until(async () => (await focused()) === "Cancel", "Cancel");
  await until(async () => (await received()).takeover.sockets === 1, "the socket");
  await say({ type: "started" });
  await until(async () => (await focused()) === "application", "the screen");
  await page.keyboard.press("Control+Shift+Enter");
  assert.equal(await focused(), "End");
  await page.keyboard.press("Enter");
  await shows(page, "You ended the takeover.");
  assert.equal(await focused(), "status");
});

test("a start that fails says why", async (t) => {
  const { page } = await open(t, "console-takeover.html#endpoint", { startError: "another takeover is open" });
  await button(page, "Ask and start").click();
  await shows(page, "Not started: another takeover is open");
  assert.equal(await page.evaluate(() => window.sockets), 0);
});

test("the second click of a double click does nothing to the button it lands on", async (t) => {
  for (const [across, next] of [[0.2, "Full screen"], [0.8, "Cancel"]]) {
    const { page, say, received } = await open(t, "console-takeover.html#endpoint");
    // By place, as a hand does it: the second click is on whatever is there by then.
    const doubleClick = async (name, next) => {
      const { x, y, width, height } = await button(page, name).boundingBox();
      const at = [x + width * across, y + height / 2];
      await page.mouse.click(...at);
      await button(page, next).waitFor();
      assert.equal(await page.evaluate(([x, y]) => document.elementFromPoint(x, y).textContent, at), next);
      await page.mouse.down({ clickCount: 2 });
      await page.mouse.up({ clickCount: 2 });
    };
    await doubleClick("Ask and start", next);
    await until(async () => (await received()).takeover.sockets === 1, "the socket");
    await say({ type: "started" });
    await button(page, "End").waitFor();
    assert.equal(await page.evaluate(() => document.fullscreenElement), null);
    await doubleClick("End", "Ask and start");
    await shows(page, "You ended the takeover.");
    assert.equal((await received()).calls.filter((c) => c === "StartConsoleTakeover").length, 1);
  }
});

for (const [width, height] of [[1280, 800], [390, 844]]) {
  test(`Search catalog shows its box and every Use button at ${width} wide`, async (t) => {
    const { page, errors } = await open(t, "index.html#/endpoints/endpoint/software", { windows: true });
    await page.setViewportSize({ width, height });
    await button(page, "Search catalog").click();
    const box = page.getByLabel("Search the winget catalog");
    const within = async (locator) => {
      const { x, y, width: w, height: h } = await locator.boundingBox();
      return x >= 0 && y >= 0 && x + w <= width && y + h <= height;
    };
    await until(() => box.evaluate((e) => e === document.activeElement), "the search box to take focus");
    assert.ok(await within(box), "the search box is on screen");
    assert.ok((await box.evaluate((e) => e.getBoundingClientRect().bottom + scrollY)) > height, "it opened below the fold");

    await box.fill("git");
    await box.press("Enter");
    const uses = page.getByRole("button", { name: /^Use / });
    await uses.first().waitFor();
    for (const use of await uses.all()) {
      await use.scrollIntoViewIfNeeded();
      assert.ok(await within(use), "Use is on screen");
    }
    const table = page.locator(".scroll", { has: uses.first() });
    assert.ok(await table.evaluate((e) => e.scrollWidth <= e.clientWidth), "the results do not scroll sideways");
    await button(page, "Use Git.Git").click();
    assert.equal(await page.getByLabel("Install application", { exact: true }).inputValue(), "Git.Git");
    assert.deepEqual(errors, []);
  });
}

test("Cancel before the Server has answered gives the ticket up and opens nothing", async (t) => {
  const { page, received } = await open(t, "console-takeover.html#endpoint");
  let release;
  const held = new Promise((done) => (release = done));
  await page.route("**/StartConsoleTakeover", async (route) => {
    await held;
    await route.continue();
  });
  await button(page, "Ask and start").click();
  await button(page, "Cancel").click();
  // Start is not offered while the ticket still holds the Endpoint's place.
  await shows(page, "Cancelling…");
  assert.ok(await button(page, "Cancel").isDisabled());
  assert.equal(await button(page, "Ask and start").count(), 0);
  release();
  await shows(page, "You ended the takeover.");
  await button(page, "Ask and start").waitFor();
  assert.ok((await received()).calls.includes("CancelConsoleTakeover"));
  assert.equal(await page.evaluate(() => window.sockets), 0);
});

test("Cancel while the WebSocket is connecting ends it once it can be told", async (t) => {
  const { page, received } = await open(t, "console-takeover.html#endpoint");
  // In the same task as the socket is made, so that it cannot have opened yet.
  await page.evaluate(() => {
    const Made = window.WebSocket;
    window.WebSocket = class extends Made {
      constructor(...args) {
        super(...args);
        queueMicrotask(() => [...document.querySelectorAll("button")].find((b) => b.textContent === "Cancel").click());
      }
    };
  });
  await button(page, "Ask and start").click();
  await shows(page, "You ended the takeover.");
  assert.deepEqual((await received()).takeover.texts, ['{"type":"end"}']);
});

test("the picture is drawn within the page's policy, and text frames leave noVNC alone", async (t) => {
  const { page, errors, say, received, policy } = await takeover(t);
  assert.equal(policy, "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  await shows(page, "Open: you see the screen of WS-01\\sam.");
  assert.ok(await asksBeforeLeaving(page));
  assert.ok((await received()).takeover.jpeg, "no part went as JPEG");
  assert.ok(near(await pixel(page, 48, 16), RED));
  // The pointer is drawn from a data: address.
  await until(async () => (await page.locator(".screen canvas").evaluate((c) => c.style.cursor)).startsWith('url("data:'), "the pointer");
  await say(state({ monitors: 2 }));
  await say({ type: "something_new" });
  await say({ type: "repaint" });
  await until(async () => near(await pixel(page, 16, 16), RED), "the next picture");
  await shows(page, "Open");
  // noVNC answers the fence that follows a picture, as the Agent waits for.
  await until(async () => (await received()).takeover.handled > 0, "the picture being handled");
  const got = (await received()).takeover;
  assert.equal(got.early, 0);
  assert.equal(got.closed, 0);
  assert.deepEqual(await page.evaluate(() => window.violations), []);
  assert.deepEqual(await page.evaluate(() => window.clipboardCalls), []);
  assert.deepEqual(errors, []);
});

test("pauses and an administrator window are told and cleared", async (t) => {
  for (const privateDesktop of [AVAILABLE, OS_UNSUPPORTED]) {
    const { page, say } = await takeover(t, { privateDesktop });
    const cover = page.locator(".cover");
    const link = page.getByRole("link", { name: "Private Desktop" });
    for (const [pause, text] of [
      ["locked", "The computer is locked"],
      ["secure_screen", "Waiting for the person at the computer: Windows is asking for permission"],
    ]) {
      await say(state({ pause }));
      await shows(page, text);
      assert.equal(await cover.textContent(), text);
      assert.equal(await link.count(), pause === "locked" && privateDesktop === AVAILABLE ? 1 : 0);
      if (await link.count()) assert.equal(await link.getAttribute("href"), "private-desktop.html#endpoint");
      await say(state());
      await shows(page, "Open");
      await cover.waitFor({ state: "detached" });
      assert.equal(await link.count(), 0);
    }
    for (const [over, text] of [
      [{ pause: "our_message" }, "Waiting for the person to answer a message"],
      [{ admin_window: true }, "This window runs as administrator. Only the person at the computer can use it."],
    ]) {
      await say(state(over));
      await shows(page, text);
      await say(state());
      await page.getByText(text).waitFor({ state: "detached" });
    }
    await say({ type: "ended", reason: "nobody_at_screen" });
    await shows(page, "Nobody is signed in");
    await button(page, "Ask and start").waitFor();
    assert.equal(await link.count(), privateDesktop === AVAILABLE ? 1 : 0);
    assert.equal(await page.locator(".screen canvas").count(), 0);
  }
});

test("the toolbar", async (t) => {
  const { page, say, received } = await takeover(t);
  const texts = async () => (await received()).takeover.texts;

  const monitor = page.getByLabel("Monitor");
  await say(state({ monitors: 1 }));
  assert.equal(await monitor.count(), 0);
  await say(state({ monitors: 2 }));
  await monitor.selectOption({ label: "2" });
  await until(async () => (await texts()).includes('{"type":"monitor","index":1}'), "the monitor");

  await button(page, "Keyboard: by position").click();
  await button(page, "Keyboard: by character").click();
  await button(page, "Keyboard: by position").waitFor();
  await until(async () => (await texts()).length === 3, "the keyboard");
  assert.deepEqual((await texts()).slice(1), ['{"type":"keyboard","by":"character"}', '{"type":"keyboard","by":"position"}']);

  // Keysym and XT scancode of each key.
  const alt = [0xffe9, 0x38];
  const tab = [0xff09, 0x0f];
  const ctrl = [0xffe3, 0x1d];
  // Without a position, so that it is a W whatever the Endpoint's layout.
  const w = [0x77, 0];
  let seen = 0;
  for (const [name, keys] of [
    ["Alt+Tab", [alt, tab]],
    ["Windows key", [[0xffeb, 0xdb]]],
    ["Escape", [[0xff1b, 0x01]]],
    ["Ctrl+W", [ctrl, w]],
    ["Print Screen", [[0xff61, 0x54]]],
  ]) {
    await page.getByText("Send keys").click();
    await button(page, name).click();
    const wanted = [...keys.map(([keysym, code]) => ({ keysym, code, down: true })), ...[...keys].reverse().map(([keysym, code]) => ({ keysym, code, down: false }))];
    await until(async () => (await received()).takeover.keys.length >= seen + wanted.length, name);
    assert.deepEqual((await received()).takeover.keys.slice(seen), wanted, name);
    seen += wanted.length;
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute("aria-label")), "Remote screen", name);
  }

  const sizes = () =>
    page.evaluate(() => {
      const screen = document.querySelector(".screen");
      const canvas = screen.querySelector("canvas");
      return { screen: screen.clientHeight, canvas: [canvas.clientWidth, canvas.clientHeight] };
    });
  await page.setViewportSize({ width: 1200, height: 500 });
  await until(async () => {
    const s = await sizes();
    return s.canvas[1] < 600 && Math.abs(s.canvas[1] - s.screen) <= 2;
  }, "fitted");
  await page.getByLabel("Size").selectOption("actual");
  await until(async () => String((await sizes()).canvas) === "800,600", "actual size");
  assert.ok(await page.locator(".screen > div").evaluate((d) => d.scrollHeight > d.clientHeight), "nothing to scroll");

  await button(page, "Full screen").click();
  await until(() => page.evaluate(() => document.fullscreenElement?.matches(".area") && !!document.fullscreenElement.querySelector(".toolbar") && !!document.fullscreenElement.querySelector(".screen canvas")), "full screen");
  await button(page, "Leave full screen").click();
  await until(() => page.evaluate(() => !document.fullscreenElement), "no longer full screen");

  await button(page, "End").click();
  await shows(page, "You ended the takeover.");
  assert.equal((await texts()).at(-1), '{"type":"end"}');
});

test("Tab goes to the remote screen, and Ctrl+Shift+Enter leaves it with no key held", async (t) => {
  const { page, say, received } = await takeover(t);
  const focused = () => page.evaluate(() => document.activeElement.getAttribute("aria-label") ?? document.activeElement.textContent);
  assert.equal(await focused(), "Remote screen");
  await page.keyboard.press("Tab");
  await until(async () => (await received()).takeover.keys.length === 2, "Tab");
  assert.equal(await focused(), "Remote screen");
  await page.getByText("press Ctrl+Shift+Enter").waitFor();

  await page.keyboard.down("Control");
  await page.keyboard.down("Shift");
  await page.keyboard.press("Enter");
  await page.keyboard.up("Shift");
  await page.keyboard.up("Control");
  assert.equal(await focused(), "End");
  await until(async () => (await received()).takeover.keys.length >= 6, "the releases");
  const keys = (await received()).takeover.keys.slice(2).map((k) => `${k.keysym.toString(16)} ${k.down}`);
  assert.deepEqual(keys.sort(), ["ffe1 false", "ffe1 true", "ffe3 false", "ffe3 true"]);

  // An end while the screen has the focus moves it to the status, not to a button.
  await page.locator(".screen canvas").focus();
  await say({ type: "ended", reason: "stopped" });
  await until(() => page.evaluate(() => document.activeElement.getAttribute("role") === "status"), "the focus");
});

test("only the takeover page loads noVNC", () => {
  // A string of noVNC's own that survives minifying.
  const marker = "Unexpected server disconnect";
  const loads = (name) => {
    const seen = new Set();
    const queue = [...readFileSync(new URL(name, dist), "utf8").matchAll(/(?:src|href)="\/(assets\/[^"]+\.js)"/g)].map((m) => m[1]);
    let found = false;
    while (queue.length) {
      const script = queue.pop();
      if (seen.has(script)) continue;
      seen.add(script);
      const code = readFileSync(new URL(script, dist), "utf8");
      found ||= code.includes(marker);
      for (const m of code.matchAll(/(?:from|import)\s*\(?\s*["'`]\.\/([^"'`]+\.js)["'`]/g)) queue.push(`assets/${m[1]}`);
    }
    assert.ok(seen.size, name);
    return found;
  };
  assert.deepEqual(
    ["console-takeover.html", "index.html", "remote-shell.html", "private-desktop.html"].map(loads),
    [true, false, false, false],
  );
});
