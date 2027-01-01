/** What an Endpoint's Software tab says about winget, and when Install winget can be pressed. */

import type { WingetSetup } from "./gen/valencermm/common/v1/common_pb";

// WingetState's numbers: the generated enum cannot be imported under `node --test`.
const MISSING = 1;
const TOO_OLD = 2;
const UNUSABLE = 4;

/** The note about winget, and whether Install winget goes with it. `notAvailable` is the Software
 *  updates state, which is all an older Agent reports. */
export function wingetNote(setup: WingetSetup | undefined, notAvailable: boolean): { text: string; install: boolean } | undefined {
  const state: number | undefined = setup?.state || undefined;
  if (setup?.checkFailed) {
    const failed = "The last check for Software updates failed.";
    const broken: number = setup.state; // May be UNSPECIFIED, which `state` above drops.
    if (broken !== TOO_OLD && broken !== UNUSABLE) return { text: failed, install: false };
    const winget = broken === TOO_OLD ? `winget too old (version ${setup.version})` : "winget cannot be used on this Endpoint";
    const unsupported = setup.supported ? "" : ": not supported on this Windows version";
    return { text: `${winget}${unsupported}. ${failed}`, install: setup.supported };
  }
  if (!setup || state === undefined) return notAvailable ? { text: "winget not available on this Endpoint", install: false } : undefined;
  if (state !== MISSING && state !== TOO_OLD) return undefined;
  const text = state === MISSING ? "winget not available on this Endpoint" : `winget too old (version ${setup.version})`;
  return setup.supported ? { text, install: true } : { text: `${text}: not supported on this Windows version`, install: false };
}

/** Why Install winget cannot be pressed now, or "". */
export function wingetDisabledReason(e: { revoked: boolean; online: boolean; softwareRunning: boolean; updateUnfinished: boolean }): string {
  if (e.revoked) return "The Endpoint is revoked.";
  if (!e.online) return "The Endpoint is Offline.";
  if (e.softwareRunning) return "A Software install is running on this Endpoint.";
  if (e.updateUnfinished) return "An Update Install is requested or running on this Endpoint.";
  return "";
}

export function wingetConfirmText(hostname: string): string {
  return `Install winget on ${hostname}?`;
}

// SoftwareInstallStatus's numbers: Skipped (Offline), Not available and Rejected (busy).
const REFUSALS = [3, 4, 5];

/** Whether the record `bootstrapWinget` returned was refused: nothing was sent to the Agent. */
export function wingetRefused(status: number): boolean {
  return REFUSALS.includes(status);
}

/** Whether an Install winget in `pending` ended, so the winget setup may have changed. Adds the
 *  Running ones (and those waiting for their turn) to `pending` and takes the ended ones out. */
export function wingetFinished(pending: Set<string>, installs: { id: string; winget: boolean; running: boolean }[]): boolean {
  let finished = false;
  for (const i of installs) {
    if (i.running) {
      if (i.winget) pending.add(i.id);
    } else if (pending.delete(i.id)) {
      finished = true;
    }
  }
  return finished;
}
