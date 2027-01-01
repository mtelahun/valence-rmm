import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { Interpreter, SoftwareInstallAction } from "./gen/valencermm/common/v1/common_pb";
import { CommandStatus, SoftwareInstallStatus, type CommandRecord, type Endpoint, type Environment, type InstallSoftwareOnEnvironmentResponse, type RunCommandBatchResponse, type SoftwareInstallRecord } from "./gen/valencermm/operator/v1/operator_pb";
import { all, api, message, needsLogin } from "./api";
import { decoder, INTERPRETERS, outcome } from "./detail";
import { ACCESS_LOST, confirmWingetText, REFUSED, SOFTWARE_OUTCOMES, summaryText } from "./software-outcomes";

const STATUS_LABELS = new Map([
  [CommandStatus.DISPATCHED, "Dispatched"],
  [CommandStatus.COMPLETED, "Completed"],
  [CommandStatus.OUTCOME_UNKNOWN, "Outcome unknown"],
]);

function BatchView({ batch, again, failed }: { batch: RunCommandBatchResponse; again: () => void; failed: (e: unknown) => void }) {
  const [records, setRecords] = useState(new Map<string, CommandRecord>());
  const status = (id: string) => records.get(id)?.status ?? CommandStatus.DISPATCHED;
  const running = batch.commands.some((c) => status(c.commandId) === CommandStatus.DISPATCHED);

  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => {
      all(async (pageToken) => {
        const r = await api.listCommands({ batchId: batch.batchId, pageSize: 1000, pageToken });
        return { items: r.commands, next: r.nextPageToken };
      })
        .then((list) => {
          setRecords((old) => new Map([...old, ...list.map((c): [string, CommandRecord] => [c.id, c])]));
        })
        .catch(failed);
    }, 3000);
    return () => {
      clearInterval(timer);
    };
  }, [batch.batchId, running]);

  return (
    <div class="stack">
      <h4>Commands ({batch.commands.length})</h4>
      {batch.commands.length === 0 && <p class="muted">No Commands were started: every Endpoint was skipped.</p>}
      {batch.commands.map((c) => {
        const r = records.get(c.commandId);
        return (
          <details key={c.commandId} class="history">
            <summary>
              {c.endpointHostname} · <strong>{STATUS_LABELS.get(status(c.commandId))}</strong>
              {r?.result && ` · ${outcome(r)}`}
            </summary>
            {r?.result && (
              <>
                <h4>stdout</h4>
                <pre>{decoder.decode(r.result.stdout)}</pre>
                <h4>stderr</h4>
                <pre>{decoder.decode(r.result.stderr)}</pre>
                {r.result.truncated && <p class="muted">Output was truncated by the Agent.</p>}
              </>
            )}
          </details>
        );
      })}
      <h4>Skipped ({batch.skipped.length})</h4>
      {batch.skipped.length === 0 && <p class="muted">No Endpoints were skipped.</p>}
      {batch.skipped.map((s) => (
        <p key={s.endpointId}>
          {s.endpointHostname} · <span class="muted">{s.reason}</span>
        </p>
      ))}
      <div>
        <button type="button" onClick={again}>
          Run another
        </button>
      </div>
    </div>
  );
}

export function RunOnEnvironment({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [endpoints, setEndpoints] = useState<Endpoint[] | undefined>(undefined);
  const [interpreter, setInterpreter] = useState(Interpreter.SH);
  const [timeout, setTimeoutSeconds] = useState(300);
  const [script, setScript] = useState("");
  const [chosenMode, setChosenMode] = useState(false);
  const [chosen, setChosen] = useState(new Set<string>());
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [batch, setBatch] = useState<RunCommandBatchResponse | undefined>(undefined);

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEndpoints({ environmentId: environment.id, pageToken });
      return { items: r.endpoints, next: r.nextPageToken };
    })
      .then(setEndpoints)
      .catch(failed);
  }, [environment.id]);

  const count = chosenMode ? chosen.size : (endpoints?.length ?? 0);
  const interpreterLabel = INTERPRETERS.find(([v]) => v === interpreter)?.[1];

  const run = async () => {
    setBusy(true);
    try {
      setBatch(
        await api.runCommandBatch({
          environmentId: environment.id,
          endpointIds: chosenMode ? [...chosen] : [],
          interpreter,
          script,
          timeoutSeconds: timeout,
        }),
      );
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else {
        setError(message(err));
        setConfirming(false);
      }
    } finally {
      setBusy(false);
    }
  };

  if (batch) {
    return (
      <section>
        <h3>Run on Environment</h3>
        <BatchView
          batch={batch}
          failed={failed}
          again={() => {
            setBatch(undefined);
            setConfirming(false);
            setScript("");
          }}
        />
      </section>
    );
  }

  return (
    <section>
      <h3>Run on Environment</h3>
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {confirming ? (
        <div class="stack">
          <p>
            Run this script on {environment.name} ({interpreterLabel}), {chosenMode ? (count === 1 ? "the 1 chosen Endpoint" : `${count} chosen Endpoints`) : count === 1 ? "the 1 Endpoint" : `all ${count} Endpoints`}?
          </p>
          <p class="muted">Offline and Revoked Endpoints are skipped, never queued.</p>
          <div>
            <button type="button" class="danger" disabled={busy} onClick={() => void run()}>
              {busy ? "Running…" : "Run"}
            </button>{" "}
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setConfirming(false);
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <form
          class="command"
          onSubmit={(e) => {
            e.preventDefault();
            setError("");
            setConfirming(true);
          }}
        >
          <div class="toolbar">
            <label>
              Interpreter{" "}
              <select
                value={interpreter}
                onChange={(e) => {
                  setInterpreter(Number(e.currentTarget.value) as Interpreter);
                }}
              >
                {INTERPRETERS.map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Timeout (seconds){" "}
              <input
                type="number"
                min={1}
                max={3600}
                value={timeout}
                onInput={(e) => {
                  setTimeoutSeconds(Number(e.currentTarget.value));
                }}
                required
              />
            </label>
          </div>
          <textarea
            aria-label="Script"
            rows={5}
            value={script}
            onInput={(e) => {
              setScript(e.currentTarget.value);
            }}
            required
          />
          <div class="toolbar">
            <label>
              <input
                type="radio"
                name={`mode-${environment.id}`}
                checked={!chosenMode}
                onChange={() => {
                  setChosenMode(false);
                }}
              />{" "}
              All Endpoints
            </label>
            <label>
              <input
                type="radio"
                name={`mode-${environment.id}`}
                checked={chosenMode}
                onChange={() => {
                  setChosenMode(true);
                }}
              />{" "}
              Choose Endpoints
            </label>
          </div>
          {endpoints === undefined ? (
            <p class="muted">Loading…</p>
          ) : endpoints.length === 0 ? (
            <p class="muted">This Environment has no Endpoints.</p>
          ) : (
            chosenMode && (
              <div class="stack">
                {endpoints.map((e) => (
                  <label key={e.id} class="check">
                    <input
                      type="checkbox"
                      checked={chosen.has(e.id)}
                      onChange={(ev) => {
                        const next = new Set(chosen);
                        if (ev.currentTarget.checked) next.add(e.id);
                        else next.delete(e.id);
                        setChosen(next);
                      }}
                    />{" "}
                    {e.hostname || <span class="muted">(not reported yet)</span>}{" "}
                    <span class={e.revoked ? "badge revoked" : e.online ? "badge online" : "badge offline"}>{e.revoked ? "Revoked" : e.online ? "Online" : "Offline"}</span>
                  </label>
                ))}
              </div>
            )
          )}
          <div>
            <button type="submit" disabled={count === 0}>
              Run…
            </button>
          </div>
        </form>
      )}
    </section>
  );
}

/**
 * One announced line: how many Endpoints were sent the request, wait or were skipped, by reason.
 * Rendered empty until there are `installs`, and kept mounted: screen readers announce text
 * set in an existing live region, not a region inserted with its text.
 */
export function SoftwareSummary({
  installs,
  refused = [],
  accessLost = [],
}: {
  installs?: SoftwareInstallRecord[];
  refused?: string[];
  accessLost?: string[];
}) {
  if (!installs) return <p role="status" />;
  return <p role="status">{summaryText(installs, refused.length, accessLost.length)}</p>;
}

/** Each Endpoint's outcome of one request; `refused` and `accessLost` Endpoints are known only by id. */
export function SoftwareOutcomes({
  installs,
  refused = [],
  accessLost = [],
}: {
  installs: SoftwareInstallRecord[];
  refused?: string[];
  accessLost?: string[];
}) {
  return (
    <>
      <h4>Endpoints ({installs.length + refused.length + accessLost.length})</h4>
      {installs.map((i) => {
        const hostname = i.endpointHostname || <span class="muted">(not reported yet)</span>;
        return (
          <p key={i.id}>
            {i.status === SoftwareInstallStatus.RUNNING || i.status === SoftwareInstallStatus.WAITING ? <a href={`#/endpoints/${i.endpointId}/software`}>{hostname}</a> : hostname} ·{" "}
            <strong>{SOFTWARE_OUTCOMES.get(i.status)}</strong>
          </p>
        );
      })}
      {refused.map((id) => (
        <p key={id}>
          {id} · <strong>{REFUSED}</strong>
        </p>
      ))}
      {accessLost.map((id) => (
        <p key={id}>
          {id} · <strong>{ACCESS_LOST}</strong>
        </p>
      ))}
    </>
  );
}

export function InstallSoftwareOnEnvironment({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [count, setCount] = useState<number | undefined>(undefined);
  const [uninstall, setUninstall] = useState(false);
  const [upgradeAll, setUpgradeAll] = useState(false);
  const [text, setText] = useState("");
  const [version, setVersion] = useState("");
  const [hold, setHold] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<InstallSoftwareOnEnvironmentResponse | undefined>(undefined);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const alertRef = useRef<HTMLParagraphElement>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);
  const submitRef = useRef<HTMLButtonElement>(null);
  const mounted = useRef(false);

  // Keep focus on the view the Operator is in; the element it was on is gone after each switch.
  useLayoutEffect(() => {
    if (!mounted.current) {
      mounted.current = true;
      return;
    }
    if (result) headingRef.current?.focus();
    else if (confirming) confirmRef.current?.focus();
    else if (error) alertRef.current?.focus();
    else (textRef.current?.disabled ? submitRef : textRef).current?.focus();
  }, [confirming, result]);

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEndpoints({ environmentId: environment.id, pageToken });
      return { items: r.endpoints, next: r.nextPageToken };
    })
      .then((list) => {
        setCount(list.length);
      })
      .catch(failed);
  }, [environment.id]);

  const ids = text.split(/[\s,]+/).filter((i) => i);
  const pinned = !uninstall && version.trim() !== "";
  const pinError = pinned && (upgradeAll || new Set(ids).size > 1) ? "A version needs exactly one winget id, not Upgrade all." : "";

  const run = async () => {
    if (busy) return;
    setBusy(true);
    try {
      setResult(
        await api.installSoftwareOnEnvironment(
          uninstall
            ? { environmentId: environment.id, action: SoftwareInstallAction.UNINSTALL, uninstallIds: ids }
            : { environmentId: environment.id, ids: upgradeAll ? [] : ids, all: upgradeAll, version: pinned ? version.trim() : undefined, hold: pinned && hold },
        ),
      );
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else {
        setError(message(err));
        setConfirming(false);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <h3 ref={headingRef} tabIndex={-1}>
        {uninstall ? "Uninstall" : "Install"} software
      </h3>
      <SoftwareSummary installs={result?.installs} accessLost={result?.accessLostEndpointIds} />
      {result ? (
        <div class="stack" key="result">
          <SoftwareOutcomes installs={result.installs} accessLost={result.accessLostEndpointIds} />
          {result.installs.length === 0 && <p class="muted">This Environment has no Endpoints.</p>}
          <div>
            <button
              type="button"
              onClick={() => {
                setResult(undefined);
                setConfirming(false);
                setText("");
                setVersion("");
                setHold(false);
              }}
            >
              {uninstall ? "Uninstall another" : "Install another"}
            </button>
          </div>
        </div>
      ) : (
        <>
          {error && (
            <p class="error" role="alert" ref={alertRef} tabIndex={-1}>
              {error}
            </p>
          )}
          {confirming ? (
            <div class="stack">
              <p>
                {uninstall ? `Uninstall ${ids.join(", ")}` : upgradeAll ? "Upgrade all listed Software updates" : `Install ${ids.join(", ")}${pinned ? ` version ${version.trim()}` : ""}`} on {environment.name} ({count === 1 ? "1 Endpoint" : `${count} Endpoints`})?
              </p>
              {uninstall && ids.some((i) => environment.requiredWingetApplications.some((a) => a.toLowerCase() === i.toLowerCase())) && (
                <p>An id listed is a Required application and will be reinstalled in the next window when Software updates is on.</p>
              )}
              {pinned && hold && <p>{ids[0]} will be held on {environment.name} afterwards, once an install succeeds.</p>}
              <p class="muted">Offline Endpoints, and Windows Endpoints without winget, are skipped, never queued. Linux Endpoints are included, by package name.</p>
              <div>
                <button type="button" class="danger" ref={confirmRef} aria-disabled={busy} onClick={() => void run()}>
                  {busy ? (uninstall ? "Uninstalling…" : "Installing…") : uninstall ? "Uninstall" : "Install"}
                </button>{" "}
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setConfirming(false);
                  }}
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <form
              class="command"
              onSubmit={(e) => {
                e.preventDefault();
                setError("");
                setConfirming(true);
              }}
            >
              <textarea
                ref={textRef}
                aria-label="winget ids or package names"
                placeholder="winget ids or Linux package names, one per line or separated by spaces or commas"
                rows={3}
                value={text}
                disabled={upgradeAll}
                onInput={(e) => {
                  setText(e.currentTarget.value);
                }}
                required={!upgradeAll}
              />
              <div class="toolbar">
                <label>
                  <input
                    type="radio"
                    name="software-action"
                    checked={!uninstall}
                    onChange={() => {
                      setUninstall(false);
                    }}
                  />{" "}
                  Install
                </label>
                <label>
                  <input
                    type="radio"
                    name="software-action"
                    checked={uninstall}
                    onChange={() => {
                      setUninstall(true);
                      setUpgradeAll(false);
                    }}
                  />{" "}
                  Uninstall
                </label>
                {!uninstall && (
                  <label>
                    Version (optional){" "}
                    <input
                      value={version}
                      placeholder="install exactly this version"
                      onInput={(e) => {
                        setVersion(e.currentTarget.value);
                        if (e.currentTarget.value.trim() === "") setHold(false);
                      }}
                    />
                  </label>
                )}
                {!uninstall && (
                  <label>
                    <input
                      type="checkbox"
                      checked={hold}
                      disabled={version.trim() === ""}
                      onChange={(e) => {
                        setHold(e.currentTarget.checked);
                      }}
                    />{" "}
                    Hold this application afterwards
                  </label>
                )}
                {!uninstall && (
                  <label>
                    <input
                      type="checkbox"
                      checked={upgradeAll}
                      onChange={(e) => {
                        setUpgradeAll(e.currentTarget.checked);
                      }}
                    />{" "}
                    Upgrade all
                  </label>
                )}
                <button type="submit" ref={submitRef} disabled={count === undefined || count === 0 || (!upgradeAll && ids.length === 0) || !!pinError}>
                  {uninstall ? "Uninstall…" : "Install…"}
                </button>
              </div>
              {pinError && (
                <p class="error" role="alert">
                  {pinError}
                </p>
              )}
              <p class="muted">Linux Endpoints are included, by package name. Upgrade all, Version and Hold do not apply to them (upgrades are Updates; see Patching), so they show not available.</p>
            </form>
          )}
        </>
      )}
    </section>
  );
}

export function InstallWingetOnEnvironment({ environment, failed }: { environment: Environment; failed: (e: unknown) => void }) {
  const [count, setCount] = useState<number | undefined>(undefined);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<InstallSoftwareOnEnvironmentResponse | undefined>(undefined);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const alertRef = useRef<HTMLParagraphElement>(null);
  const startRef = useRef<HTMLButtonElement>(null);
  const mounted = useRef(false);

  // Keep focus on the view the Operator is in; the element it was on is gone after each switch.
  useLayoutEffect(() => {
    if (!mounted.current) {
      mounted.current = true;
      return;
    }
    if (result) headingRef.current?.focus();
    else if (confirming) confirmRef.current?.focus();
    else if (error) alertRef.current?.focus();
    else startRef.current?.focus();
  }, [confirming, result]);

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEndpoints({ environmentId: environment.id, pageToken });
      return { items: r.endpoints, next: r.nextPageToken };
    })
      .then((list) => {
        setCount(list.length);
      })
      .catch(failed);
  }, [environment.id]);

  const run = async () => {
    if (busy) return;
    setBusy(true);
    try {
      setResult(await api.bootstrapWingetOnEnvironment({ environmentId: environment.id }));
    } catch (err) {
      if (needsLogin(err)) failed(err);
      else {
        setError(message(err));
        setConfirming(false);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <h3 ref={headingRef} tabIndex={-1}>
        Install winget
      </h3>
      <SoftwareSummary installs={result?.installs} accessLost={result?.accessLostEndpointIds} />
      {result ? (
        <div class="stack" key="result">
          <SoftwareOutcomes installs={result.installs} accessLost={result.accessLostEndpointIds} />
          {result.installs.length + result.accessLostEndpointIds.length === 0 && <p class="muted">This Environment has no Endpoints.</p>}
          <div>
            <button
              type="button"
              onClick={() => {
                setResult(undefined);
                setConfirming(false);
              }}
            >
              Back
            </button>
          </div>
        </div>
      ) : (
        <>
          {error && (
            <p class="error" role="alert" ref={alertRef} tabIndex={-1}>
              {error}
            </p>
          )}
          {confirming && count !== undefined ? (
            <div class="stack">
              <p>{confirmWingetText(environment.name, count)}</p>
              <p class="muted">Only Windows Endpoints get winget. Offline ones are skipped, and a winget recent enough is left as it is.</p>
              <div>
                <button type="button" class="danger" ref={confirmRef} aria-disabled={busy} onClick={() => void run()}>
                  {busy ? "Requesting…" : "Install winget"}
                </button>{" "}
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setConfirming(false);
                  }}
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <div class="stack">
              <p class="muted">{count === 0 ? "This Environment has no Endpoints." : "Puts winget on the Windows Endpoints that lack it or have an old one, from the release the Server holds."}</p>
              <div>
                <button
                  type="button"
                  ref={startRef}
                  disabled={!count}
                  onClick={() => {
                    setError("");
                    setConfirming(true);
                  }}
                >
                  Install winget…
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
