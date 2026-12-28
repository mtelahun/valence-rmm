// After Windows has the password through Network Level Authentication, RDP sends it once more, in
// the Client Info message (MS-RDPBCGR 2.2.1.11), where the Server could read it. This blanks it.

const u16le = (b: Uint8Array, at: number) => b[at] | (b[at + 1] << 8);
const u16be = (b: Uint8Array, at: number) => (b[at] << 8) | b[at + 1];

/** The length of the message `b` starts with, or undefined while too little of it is there. */
function messageLength(b: Uint8Array): number | undefined {
  // DER, as in the RDCleanPath request and CredSSP. Neither comes near 64 KiB.
  if (b[0] === 0x30) {
    if (b.length < 2) return;
    if (b[1] < 0x80) return 2 + b[1];
    if (b[1] === 0x81) return b.length < 3 ? undefined : 3 + b[2];
    if (b[1] === 0x82) return b.length < 4 ? undefined : 4 + u16be(b, 2);
  }
  // TPKT, around everything after that.
  if (b[0] === 0x03) {
    if (b.length < 4) return;
    if (b[1] === 0 && u16be(b, 2) > 7) return u16be(b, 2);
  }
  throw new Error("not a message that comes before Client Info");
}

/** Whether `m` is a whole message that comes before Client Info. */
function comesBefore(m: Uint8Array): boolean {
  const has = (at: number, ...bytes: number[]) => bytes.every((byte, i) => m[at + i] === byte);
  if (m[0] === 0x30) {
    const version = m[1] < 0x80 ? 2 : m[1] - 0x80 + 2;
    const rdCleanPath = has(version, 0xa0, 4, 2, 2, 0x0d, 0x3e);
    const credSsp = has(version, 0xa0, 3, 2, 1) && m[version + 4] >= 2 && m[version + 4] <= 6;
    return rdCleanPath || credSsp;
  }
  if (!has(4, 0x02, 0xf0, 0x80)) return false;
  return (
    has(7, 0x7f, 0x65) || // Connect Initial
    (m[7] === 0x04 && m.length === 12) || // Erect Domain
    (m[7] === 0x28 && m.length === 8) || // Attach User
    (m[7] === 0x38 && m.length === 12) // Channel Join
  );
}

/** Where the password is in `m`, a Client Info message; undefined when `m` is not one. */
function passwordIn(m: Uint8Array): [start: number, end: number] | undefined {
  // X.224 data, then MCS send-data: initiator, channel, flags, and a length in one or two bytes.
  if (u16be(m, 4) !== 0x02f0 || m[6] !== 0x80 || m[7] !== 0x64 || m[12] !== 0x70) return;
  const long = m[13] >= 0x80;
  const security = long ? 15 : 14;
  if (m.length - security !== (long ? u16be(m, 13) & 0x7fff : m[13])) return;
  // SEC_INFO_PKT, and not SEC_ENCRYPT.
  if ((u16le(m, security) & 0x48) !== 0x40) return;
  const info = security + 4;
  const strings = info + 18;
  // INFO_UNICODE: lengths are in bytes, without the two zeros that end each string.
  if (strings > m.length || !(m[info + 4] & 0x10)) return;
  let at = strings;
  const fields = [8, 10, 12, 14, 16].map((offset): [number, number] => {
    const start = at;
    const end = start + u16le(m, info + offset);
    at = end + 2;
    return [start, end];
  });
  // The domain, user name, password, shell and folder.
  if (at > m.length || fields.some(([start, end]) => (end - start) % 2 || u16le(m, end))) return;
  const [start, end] = fields[2];
  return end > start ? [start, end] : undefined;
}

/** Takes the picture socket's bytes in order and gives back those that may be sent. */
export class Blanker {
  blanked = false;
  #failed = false;
  #held = new Uint8Array(0);

  /** Throws, then and ever after, when the password may be in bytes it cannot blank. */
  push(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
    if (this.#failed) throw new Error("already failed");
    const all = new Uint8Array(this.#held.length + bytes.length);
    all.set(this.#held);
    all.set(bytes, this.#held.length);
    let done = 0;
    this.#failed = true;
    while (!this.blanked && done < all.length) {
      const rest = all.subarray(done);
      const length = messageLength(rest);
      if (length === undefined || length > rest.length) break;
      const message = rest.subarray(0, length);
      if (!comesBefore(message)) {
        const password = passwordIn(message);
        if (!password) throw new Error("no password to blank");
        message.fill(0, ...password);
        this.blanked = true;
      }
      done += length;
    }
    this.#failed = false;
    if (this.blanked) done = all.length;
    this.#held = all.slice(done);
    return all.slice(0, done);
  }
}
