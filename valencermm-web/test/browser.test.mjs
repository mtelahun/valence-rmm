// The built page with the real IronRDP packages in headless Chrome, against `stand-in`.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const ACCOUNT = "Operator";
const NOT_BLANKED = "The page could not remove the password from what it was about to send, so it sent nothing and closed the connection.";
const NOT_SENT = "The page could not make sure that it can remove the password, so it did not connect to Windows and sent no password.";
const MAY_HAVE_SENT = "The page could not make sure that it removed the password, so the password may have reached the Server.";
const LOST = "The desktop was closed, or the connection to it was lost or could not be made.";
const manifest = fileURLToPath(new URL("stand-in/Cargo.toml", import.meta.url));

let binary;
let browser;

before(async () => {
  // Not --locked: the stand-in's lockfile also covers the Server's dependencies, which change without it.
  const built = execFileSync("cargo", ["build", "--message-format=json", "--manifest-path", manifest], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 28 });
  binary = built.trim().split("\n").map((line) => JSON.parse(line)).find((m) => m.executable && m.target.name === "private-desktop-stand-in").executable;
  browser = await chromium.launch({ channel: "chrome" });
});

after(() => browser?.close());

/** Opens the page on a new stand-in. `script` runs in the page before its own code. */
async function open(t, password, script) {
  const standIn = spawn(binary, [ACCOUNT, password], { stdio: ["ignore", "pipe", "inherit"] });
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  t.after(async () => {
    await context.close();
    standIn.kill();
  });
  const [address] = await once(createInterface(standIn.stdout), "line");
  const page = await context.newPage();
  const lines = [];
  page.on("console", (m) => lines.push(m.text()));
  page.on("pageerror", (e) => lines.push(`page error: ${e.stack}`));
  await page.addInitScript(() => {
    window.violations = [];
    addEventListener("securitypolicyviolation", (e) => window.violations.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  // Allowed, so that an IronRDP that reads the clipboard gets to.
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.addInitScript(() => {
    window.clipboardCalls = [];
    for (const name of ["read", "readText", "write", "writeText"]) {
      const native = Clipboard.prototype[name];
      Clipboard.prototype[name] = function (...args) {
        window.clipboardCalls.push(name);
        return native.apply(this, args);
      };
    }
  });
  if (script) await page.addInitScript(script);
  const response = await page.goto(`${address}/private-desktop.html#endpoint`);
  assert.match(response.headers()["content-security-policy"], /script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self' data:;/);
  await page.getByRole("heading", { name: "WS-01" }).waitFor();
  const received = async () => {
    const r = await (await context.request.get(`${address}/received`)).json();
    for (const key of ["rpc", "control", "picture"]) r[key] = Buffer.from(r[key], "hex");
    return r;
  };
  return { page, lines, received, says: (text) => page.getByRole("status").filter({ hasText: text }).waitFor({ timeout: 20_000 }) };
}

async function signIn(page, password) {
  await page.getByLabel("Windows account").fill(ACCOUNT);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Start", exact: true }).click();
}

async function until(received, done) {
  for (let i = 0; i < 100; i++) {
    const r = await received();
    if (done(r)) return r;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.fail("the stand-in did not get that far");
}

/** The password field of the Client Info message in what was sent, if one is there. */
function passwordField(sent) {
  let at = 0;
  while (at < sent.length) {
    if (sent[at] === 0x30) {
      const long = sent[at + 1] - 0x80;
      at += long < 0 ? 2 + sent[at + 1] : 2 + long + sent.readUIntBE(at + 2, long);
      continue;
    }
    assert.equal(sent[at], 3, "a TPKT");
    if (sent[at + 7] === 0x64) {
      const info = at + (sent[at + 13] >= 0x80 ? 15 : 14) + 4;
      const [domain, user, password] = [8, 10, 12].map((field) => sent.readUInt16LE(info + field));
      assert.equal(sent.toString("utf16le", info + 18 + domain + 2, info + 18 + domain + 2 + user), ACCOUNT);
      const start = info + 18 + domain + 2 + user + 2;
      return sent.subarray(start, start + password);
    }
    at += sent.readUInt16BE(at + 2);
  }
}

const PASSWORDS = { "special characters": "pä$$ \"wörd\" <密码> 😀", "one letter": "a" };

for (const [name, password] of Object.entries(PASSWORDS)) {
  test(`the password does not leave the page: ${name}`, async (t) => {
    const { page, lines, received, says } = await open(t, password);
    await says("Not started.");
    // What the page asked for on load, and nothing else.
    assert.ok(!(await received()).rpc.includes(ACCOUNT));

    await signIn(page, password);
    assert.equal(await page.getByLabel("Password").count(), 0);
    await says("Connected.");
    let r = await until(received, (r) => r.connected);
    const field = passwordField(r.picture);
    assert.deepEqual(field, Buffer.alloc(Buffer.byteLength(password, "utf16le")));
    // Long enough for the pointer image to have been shown.
    await page.waitForTimeout(500);

    const picture = () =>
      page.evaluate(() => {
        const element = document.querySelector("iron-remote-desktop");
        const { width, height } = element.shadowRoot.querySelector("canvas").getBoundingClientRect();
        return { width, height, across: element.clientWidth, down: element.clientHeight };
      });
    const { width, height, across, down } = await picture();
    // The desktop's size is rounded to even numbers, and the picture keeps its shape.
    assert.ok(across - width < 8 && down - height < 8, `${width}x${height} of ${across}x${down}`);
    await page.getByRole("button", { name: "Full screen" }).click();
    await page.waitForFunction(() => document.fullscreenElement);
    await page.waitForTimeout(300);
    assert.ok((await picture()).width > width);

    // Leaving the desktop by keyboard gets to End without pressing it.
    await page.locator("iron-remote-desktop").evaluate((e) => e.focus());
    await page.keyboard.press("Control+Shift+Enter");
    await page.waitForFunction(() => !document.fullscreenElement && document.activeElement.textContent === "End");

    page.once("dialog", (dialog) => dialog.dismiss());
    await page.getByRole("button", { name: "End" }).click();
    await says("Connected.");
    r = await received();
    assert.equal(r.control.toString(), "");
    assert.equal(r.pictureClosed, false);

    page.once("dialog", (dialog) => dialog.accept());
    await page.getByRole("button", { name: "End" }).click();
    await says("Ended. You ended the desktop.");
    r = await until(received, (r) => r.pictureClosed);
    assert.equal(r.control.toString(), '{"type":"end"}');
    assert.ok(r.rpc.includes(ACCOUNT));
    assert.equal(await page.getByLabel("Password").inputValue(), "");

    if (password.length > 1) {
      const everything = Buffer.concat([r.rpc, r.control, r.picture]);
      for (const encoding of ["utf8", "utf16le"]) {
        const bytes = Buffer.from(password, encoding);
        assert.ok(!everything.includes(bytes), encoding);
        // Base64 of longer data looks different at each of three offsets.
        for (const offset of [0, 1, 2]) {
          const whole = Buffer.concat([Buffer.alloc(offset), bytes]).toString("base64");
          assert.ok(!everything.includes(whole.slice(offset ? 4 : 0, Math.floor((offset + bytes.length) / 3) * 4)), `base64 of ${encoding} at ${offset}`);
        }
      }
      assert.ok(!lines.some((line) => line.includes(password)), lines.join("\n"));
    } else {
      assert.deepEqual(lines.filter((line) => new RegExp(`(^|[^a-z])${password}([^a-z]|$)`, "i").test(line)), []);
    }
    assert.deepEqual(lines.filter((line) => /page error|clipboard/i.test(line)), []);
    assert.deepEqual(await page.evaluate(() => window.violations), []);
    assert.deepEqual(await page.evaluate(() => window.clipboardCalls), []);
  });
}

test("a wrong password is said to be one, and Start works again", async (t) => {
  const { page, received, says } = await open(t, "right password");
  await signIn(page, "wrong password");
  await says("Windows did not accept the account or password.");
  assert.equal(passwordField((await received()).picture), undefined);
  await signIn(page, "right password");
  await says("Connected.");
});

test("Client Info that cannot be blanked is not sent", async (t) => {
  // IronRDP's Client Info says it is not Unicode, so the page cannot read it.
  const { page, received, says } = await open(t, "secret password", () => {
    window.Blob = class extends Blob {
      constructor(parts, options) {
        for (const b of parts ?? []) {
          if (b instanceof Uint8Array && b[0] === 3 && b[7] === 0x64 && !window.corrupted) {
            b[(b[13] >= 0x80 ? 15 : 14) + 8] &= ~0x10;
            window.corrupted = true;
          }
        }
        super(parts, options);
      }
    };
  });
  await signIn(page, "secret password");
  await says(NOT_BLANKED);
  assert.equal(await page.evaluate(() => window.corrupted), true);
  const r = await until(received, (r) => r.pictureClosed);
  assert.ok(r.picture.length > 0);
  assert.equal(passwordField(r.picture), undefined);
  assert.equal(r.connected, false);
});

const UNREPLACEABLE = {
  "ignores the assignment": () => {
    const Native = WebSocket;
    Object.defineProperty(window, "WebSocket", { get: () => Native, set() {} });
  },
  "throws on it": () => {
    const Native = WebSocket;
    Object.defineProperty(window, "WebSocket", {
      get: () => Native,
      set() {
        throw new Error("not replaceable");
      },
    });
  },
};

for (const [how, script] of Object.entries(UNREPLACEABLE)) {
  test(`nothing is sent when WebSocket cannot be replaced: it ${how}`, async (t) => {
    const password = "secret password";
    const { page, received, says } = await open(t, password, script);
    await signIn(page, password);
    await says(NOT_SENT);
    const r = await received();
    assert.equal(r.picture.length, 0);
    assert.equal(r.connected, false);
    const everything = Buffer.concat([r.rpc, r.control, r.picture]);
    for (const encoding of ["utf8", "utf16le"]) assert.ok(!everything.includes(Buffer.from(password, encoding)), encoding);
  });
}

test("nothing is sent to an address the page did not expect", async (t) => {
  const { page, received, says } = await open(t, "secret password", () => {
    const Native = WebSocket;
    let current = Native;
    Object.defineProperty(window, "WebSocket", {
      get: () => current,
      set(value) {
        current = value;
        if (value !== Native) Object.defineProperty(value.prototype, "url", { get: () => "wss://elsewhere.invalid/" });
      },
    });
  });
  await signIn(page, "secret password");
  await says(NOT_SENT);
  const r = await received();
  assert.equal(r.picture.length, 0);
  assert.equal(r.connected, false);
});

/** IronRDP's socket is made by the page's replacement, but sends with the browser's own `send`. */
function goAround() {
  const Native = WebSocket;
  let current = Native;
  Object.defineProperty(window, "WebSocket", {
    get: () => current,
    set(value) {
      current = value;
      if (value !== Native) delete value.prototype.send;
    },
  });
}

for (const [outcome, password] of [["succeeds", "secret password"], ["fails", "wrong password"]]) {
  test(`a sign-in that went around the blanking and ${outcome} says the password may have reached the Server`, async (t) => {
    const { page, received, says } = await open(t, "secret password", goAround);
    await signIn(page, password);
    await says(MAY_HAVE_SENT);
    await until(received, (r) => r.pictureClosed);
  });
}

test("a Cancel during sign-in does not hide that the connection went around the blanking", async (t) => {
  const { page, says } = await open(t, "secret password", () => {
    const Native = WebSocket;
    // Cancels as soon as IronRDP has its socket, which is not the page's replacement.
    const Cancels = class extends Native {
      constructor(address, protocols) {
        super(address, protocols);
        if (this.url.includes("/rdp/")) document.querySelector("button.danger").click();
      }
    };
    let current = Native;
    Object.defineProperty(window, "WebSocket", {
      get: () => current,
      set(value) {
        current = value;
        // In place while the page checks, and gone before IronRDP looks.
        if (value !== Native) queueMicrotask(() => (current = Cancels));
      },
    });
  });
  await signIn(page, "wrong password");
  await says(MAY_HAVE_SENT);
});

test("a picture connection that cannot be made is not blamed on the blanking", async (t) => {
  const { page, says } = await open(t, "secret password", () => {
    const parse = JSON.parse;
    JSON.parse = (...args) => {
      const value = parse(...args);
      if (value?.type === "started") value.ticket += "0";
      return value;
    };
  });
  await signIn(page, "secret password");
  await says(LOST);
});

test("Cancel while the desktop is being asked for opens no connection", async (t) => {
  const { page, says } = await open(t, "secret password");
  const sockets = [];
  page.on("websocket", (socket) => sockets.push(socket.url()));
  const cancels = [];
  page.on("request", (request) => request.url().endsWith("/CancelPrivateDesktop") && cancels.push(request.postDataBuffer()));
  let release;
  let arrived;
  const asked = new Promise((resolve) => (arrived = resolve));
  await page.route(/\/StartPrivateDesktop$/, (route) => {
    release = () => route.continue();
    arrived();
  });
  await signIn(page, "secret password");
  await asked;
  await page.getByRole("button", { name: "Cancel" }).click();
  await release();
  await says("Not started: You cancelled it.");
  assert.deepEqual(sockets, []);
  assert.equal(cancels.length, 1);
  assert.ok(cancels[0].includes("control"));
});
