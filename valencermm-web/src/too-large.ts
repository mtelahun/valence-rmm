/** The warning beside a list on an Endpoint's page whose newer one was too large. */

// ListLimit's number: the generated enum cannot be imported under `node --test`.
const SERVER_ENTRIES = 2;

/** `limit` is the one passed; `earlier` says when the list shown is from, if there is one. */
export function tooLargeText(limit: number, earlier: string | undefined): string {
  const what = limit === SERVER_ENTRIES ? "store (over 20,000 entries)" : "send (over 1 MiB)";
  const from = earlier === undefined ? "" : ` This one is from ${earlier}.`;
  return `The Agent's last list was too large to ${what}.${from}`;
}
