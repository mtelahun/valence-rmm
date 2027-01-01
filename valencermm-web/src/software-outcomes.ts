// Wording of one Software install request on several Endpoints. Pure, so `node --test` can load it:
// the enum is imported as a type only.
import type { SoftwareInstallStatus } from "./gen/valencermm/operator/v1/operator_pb";

const RUNNING: SoftwareInstallStatus.RUNNING = 1;
const FINISHED: SoftwareInstallStatus.FINISHED = 2;
const SKIPPED_OFFLINE: SoftwareInstallStatus.SKIPPED_OFFLINE = 3;
const NOT_AVAILABLE: SoftwareInstallStatus.NOT_AVAILABLE = 4;
const REJECTED_BUSY: SoftwareInstallStatus.REJECTED_BUSY = 5;
const NOTHING_TO_INSTALL: SoftwareInstallStatus.NOTHING_TO_INSTALL = 6;
const WAITING: SoftwareInstallStatus.WAITING = 8;
const AGENT_TOO_OLD: SoftwareInstallStatus.AGENT_TOO_OLD = 9;

export const SOFTWARE_OUTCOMES = new Map<SoftwareInstallStatus, string>([
  [RUNNING, "started"],
  // The Server finishes an install at once only when every id is held.
  [FINISHED, "held"],
  [SKIPPED_OFFLINE, "skipped (offline)"],
  [NOT_AVAILABLE, "not available"],
  [REJECTED_BUSY, "rejected (busy)"],
  [NOTHING_TO_INSTALL, "nothing to install"],
  [WAITING, "waiting for its turn"],
  [AGENT_TOO_OLD, "Agent too old"],
]);

export const REFUSED = "refused (no access or deleted)";
export const ACCESS_LOST = "access to the Environment was lost";

const endpoints = (n: number) => (n === 1 ? "1 Endpoint" : `${n} Endpoints`);

/** How many Endpoints were sent the request, wait for their turn, and were skipped, by reason. */
export function summaryText(installs: { status: SoftwareInstallStatus }[], refused: number, accessLost: number): string {
  const total = installs.length + refused + accessLost;
  if (total === 0) return "No Endpoints.";
  const sent = installs.filter((i) => i.status === RUNNING || i.status === FINISHED).length;
  const waiting = installs.filter((i) => i.status === WAITING).length;
  const reasons = new Map<string, number>();
  for (const { status } of installs) {
    if (status !== RUNNING && status !== FINISHED && status !== WAITING) {
      const label = SOFTWARE_OUTCOMES.get(status) ?? "unknown";
      reasons.set(label, (reasons.get(label) ?? 0) + 1);
    }
  }
  if (refused) reasons.set(REFUSED, refused);
  if (accessLost) reasons.set(ACCESS_LOST, accessLost);
  const skipped = total - sent - waiting;
  return [
    ...(waiting ? [`Accepted for ${endpoints(waiting)}, each waiting for its turn.`] : []),
    ...(sent || !waiting ? [`Sent to ${endpoints(sent)}.`] : []),
    ...(skipped ? [`Skipped ${skipped}: ${[...reasons].map(([label, n]) => `${n} ${label}`).join(", ")}.`] : []),
  ].join(" ");
}

/** What the Operator confirms before Install winget goes to an Environment. */
export function confirmWingetText(environment: string, count: number): string {
  return `Install winget on ${environment} (${endpoints(count)})? 5 Endpoints download at a time; the rest wait for their turn.`;
}
