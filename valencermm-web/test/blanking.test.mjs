import assert from "node:assert/strict";
import { test } from "node:test";
import { Blanker } from "../src/blanking.ts";

const u16le = (n) => [n & 0xff, n >> 8];
const u16be = (n) => [n >> 8, n & 0xff];
const x224 = (...mcs) => [3, 0, ...u16be(mcs.length + 7), 2, 0xf0, 0x80, ...mcs];

const RDCLEANPATH = [0x30, 0x0a, 0xa0, 4, 2, 2, 0x0d, 0x3e, 0xa2, 2, 0x0c, 0];
const CREDSSP = [0x30, 0x81, 0x85, 0xa0, 3, 2, 1, 6, 0xa1, 0x7e, ...Array(126).fill(0x61)];
const LONG_CREDSSP = [0x30, 0x82, 1, 5, 0xa0, 3, 2, 1, 6, ...Array(256).fill(0x64)];
const CONNECT_INITIAL = x224(0x7f, 0x65, 3, 1, 2, 3);
const ERECT_DOMAIN = x224(4, 1, 0, 1, 0);
const ATTACH_USER = x224(0x28);
const CHANNEL_JOIN = x224(0x38, 0, 7, 3, 0xeb);
const BEFORE = [RDCLEANPATH, CREDSSP, LONG_CREDSSP, CONNECT_INITIAL, ERECT_DOMAIN, ATTACH_USER, CHANNEL_JOIN].flat();
const AFTER = x224(0x64, 0, 7, 3, 0xeb, 0x70, 3, 0x61, 0, 0x61);

function clientInfo(password, { account = "Operator", rest = 200, security = 0x40, flags = 0x1013b, cbPassword } = {}) {
  const fields = ["", account, password, "", ""].map((s) => [...Buffer.from(s, "utf16le")]);
  const lengths = fields.map((f) => f.length);
  if (cbPassword !== undefined) lengths[2] = cbPassword;
  const data = [
    ...u16le(security), 0, 0,
    0, 0, 0, 0, ...u16le(flags & 0xffff), ...u16le(flags >> 16),
    ...lengths.flatMap(u16le),
    ...fields.flatMap((f) => [...f, 0, 0]),
    ...Array(rest).fill(0x61),
  ];
  const length = data.length < 0x80 ? [data.length] : u16be(0x8000 | data.length);
  return x224(0x64, 0, 7, 3, 0xeb, 0x70, ...length, ...data);
}

/** The same message with zeros for the password's characters. */
const blanked = (password, options) => clientInfo("\0".repeat(password.length), options);

function send(...parts) {
  const blanker = new Blanker();
  const sent = parts.flatMap((part) => [...blanker.push(Uint8Array.from(part))]);
  return { sent, blanked: blanker.blanked };
}

const PASSWORDS = { plain: "correct horse", special: "pä$$ \"wörd\" 密码 😀", "one-letter": "a" };

for (const [name, password] of Object.entries(PASSWORDS)) {
  test(`blanks only the password: ${name}`, () => {
    const message = clientInfo(password, { account: "a user" });
    const wanted = blanked(password, { account: "a user" });
    assert.notDeepEqual(message, wanted);
    assert.deepEqual(send(message), { sent: wanted, blanked: true });
  });

  test(`split at every byte, among other messages: ${name}`, () => {
    const all = [...BEFORE, ...clientInfo(password), ...AFTER];
    const wanted = { sent: [...BEFORE, ...blanked(password), ...AFTER], blanked: true };
    for (let at = 0; at <= all.length; at++) assert.deepEqual(send(all.slice(0, at), all.slice(at)), wanted, `at ${at}`);
    assert.deepEqual(send(...all.map((byte) => [byte])), wanted);
  });
}

test("a short message, with its length in one byte", () => {
  assert.deepEqual(send(clientInfo("a", { rest: 0 })).sent, blanked("a", { rest: 0 }));
});

test("leaves the caller's bytes alone", () => {
  const message = Uint8Array.from(clientInfo("secret"));
  const copy = message.slice();
  new Blanker().push(message);
  assert.deepEqual(message, copy);
});

test("holds an incomplete message back", () => {
  const message = clientInfo("secret");
  assert.deepEqual(send(ATTACH_USER, message.slice(0, -1)), { sent: ATTACH_USER, blanked: false });
});

const change = (at, byte) => clientInfo("secret").with(at, byte);
const REFUSED = {
  "text": [...Buffer.from("secret")],
  "an unknown kind of message": x224(0x21, 0, 0),
  "an X.224 message that is not data": [3, 0, 0, 11, 6, 0xe0, 0, 0, 0, 0, 0],
  "a longer Attach User": x224(0x28, 0x73, 0),
  "DER that is neither RDCleanPath nor CredSSP": [0x30, 5, 2, 3, 0x73, 0x65, 0x63],
  "DER with a length of its own kind": [0x30, 0x80, 0xa0, 3, 2, 1, 6],
  "DER too long to be expected": [0x30, 0x83, 1, 0, 0],
  "a TPKT too short for its header": [3, 0, 0, 7, 2, 0xf0, 0x80],
  "send-data that is not Client Info": clientInfo("secret", { security: 0x80 }),
  "encrypted Client Info": clientInfo("secret", { security: 0x48 }),
  "Client Info that is not Unicode": clientInfo("secret", { flags: 0x1012b }),
  "Client Info without a password": clientInfo(""),
  "a password length that is odd": clientInfo("secret", { cbPassword: 11 }),
  "a password length that ends elsewhere": clientInfo("secret", { cbPassword: 10 }),
  "a password length past the message": clientInfo("secret", { cbPassword: 0xfffe }),
  "send-data in fragments": change(12, 0x60),
  "a send-data length that disagrees": change(14, 1),
  "send-data cut short": x224(0x64, 0, 7, 3, 0xeb, 0x70, 6, 0x40, 0, 0, 0, 0, 0),
};

for (const [name, message] of Object.entries(REFUSED)) {
  test(`sends nothing more after ${name}`, () => {
    const blanker = new Blanker();
    assert.deepEqual([...blanker.push(Uint8Array.from(BEFORE))], BEFORE);
    assert.throws(() => blanker.push(Uint8Array.from(message)));
    assert.throws(() => blanker.push(Uint8Array.from(ATTACH_USER)));
    assert.equal(blanker.blanked, false);
  });
}
