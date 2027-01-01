import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import type {
  Environment,
  InstalledSoftwareMatch,
  SearchSoftwareUpdatesResponse,
  SoftwareUpdateGroup,
  UpgradeSoftwareResponse,
  VersionCount,
} from "./gen/valencermm/operator/v1/operator_pb";
import { timestampDate } from "@bufbuild/protobuf/wkt";
import { all, api, message, needsLogin } from "./api";
import { SoftwareOutcomes, SoftwareSummary } from "./batch";

type Query = { name: string; version: string; environment: string };

export function Software({ onSessionEnded }: { onSessionEnded: () => void }) {
  const [view, setView] = useState<"installed" | "updates">("installed");
  return (
    <main>
      <h2>Software</h2>
      <nav class="tabs" aria-label="Software views">
        {(
          [
            ["installed", "Installed software"],
            ["updates", "Software updates"],
          ] as const
        ).map(([key, label]) => (
          <a
            key={key}
            href="#/software"
            aria-current={view === key ? "page" : undefined}
            onClick={(e) => {
              e.preventDefault();
              setView(key);
            }}
          >
            {label}
          </a>
        ))}
      </nav>
      {view === "installed" ? (
        <InstalledSoftware onSessionEnded={onSessionEnded} />
      ) : (
        <SoftwareUpdates onSessionEnded={onSessionEnded} />
      )}
    </main>
  );
}

function InstalledSoftware({ onSessionEnded }: { onSessionEnded: () => void }) {
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [name, setName] = useState("");
  const [version, setVersion] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [hint, setHint] = useState("");
  const [query, setQuery] = useState<Query | undefined>(undefined);
  const [matches, setMatches] = useState<InstalledSoftwareMatch[] | undefined>(undefined);
  const [grouped, setGrouped] = useState(false);
  const [groupedResult, setGroupedResult] = useState(false);
  const [versions, setVersions] = useState<VersionCount[] | undefined>(undefined);
  const [next, setNext] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const latest = useRef(0);

  const failed = (e: unknown) => {
    if (needsLogin(e)) onSessionEnded();
    else setError(message(e));
  };

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEnvironments({ pageToken });
      return { items: r.environments, next: r.nextPageToken };
    })
      .then(setEnvironments)
      .catch(failed);
  }, []);

  const run = (q: Query, pageToken: string) => {
    const id = ++latest.current;
    setLoading(true);
    setError("");
    api
      .searchInstalledSoftware({ ...q, pageToken })
      .then((r) => {
        if (id !== latest.current) return;
        setMatches((prev) => [...(pageToken ? (prev ?? []) : []), ...r.matches]);
        setNext(r.nextPageToken);
      })
      .catch((e) => {
        if (id !== latest.current) return;
        if (!pageToken) setMatches(undefined);
        failed(e);
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  };

  const runGrouped = (q: Query) => {
    const id = ++latest.current;
    setLoading(true);
    setError("");
    api
      .groupInstalledSoftwareByVersion({ name: q.name, environment: q.environment })
      .then((r) => {
        if (id === latest.current) setVersions(r.versions);
      })
      .catch((e) => {
        if (id !== latest.current) return;
        setVersions(undefined);
        failed(e);
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  };

  const pick = (n: string, v: string) => {
    const q = { ...query!, name: n, version: v };
    setName(n);
    setVersion(v);
    setGrouped(false);
    setGroupedResult(false);
    setQuery(q);
    setVersions(undefined);
    setMatches(undefined);
    setNext("");
    run(q, "");
  };

  const submit = (e: Event) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setHint("Enter a package name to search for.");
      return;
    }
    setHint("");
    const q = { name: trimmed, version: version.trim(), environment: environmentId };
    setQuery(q);
    setMatches(undefined);
    setVersions(undefined);
    setNext("");
    setGroupedResult(grouped);
    if (grouped) runGrouped(q);
    else run(q, "");
  };

  return (
    <>
      <form class="inline" onSubmit={submit}>
        <label>
          Name
          <input
            value={name}
            onInput={(e) => setName(e.currentTarget.value)}
            aria-invalid={hint ? "true" : undefined}
            aria-describedby={hint ? "name-hint" : undefined}
          />
        </label>
        <label>
          Version
          <input value={version} onInput={(e) => setVersion(e.currentTarget.value)} />
        </label>
        <label>
          Environment
          <select value={environmentId} onChange={(e) => setEnvironmentId(e.currentTarget.value)}>
            <option value="">All Environments</option>
            {environments.map((env) => (
              <option key={env.id} value={env.id}>
                {env.name}
              </option>
            ))}
          </select>
        </label>
        <label class="check">
          <input
            type="checkbox"
            checked={grouped}
            onChange={(e) => setGrouped(e.currentTarget.checked)}
          />
          Group by version
        </label>
        <button type="submit" disabled={loading}>
          Search
        </button>
      </form>
      {hint && (
        <p class="error" id="name-hint">
          {hint}
        </p>
      )}
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {!query ? (
        <p class="muted">Enter a package name to search installed software.</p>
      ) : groupedResult ? (
        versions === undefined ? (
          loading && <p class="muted">Loading…</p>
        ) : versions.length === 0 ? (
          <p class="muted">No installed software matches.</p>
        ) : (
          <div class="scroll">
            <table>
              <thead>
                <tr>
                  <th>Package</th>
                  <th>Version</th>
                  <th>Endpoints</th>
                </tr>
              </thead>
              <tbody>
                {versions.map((v) => (
                  <tr key={`${v.name}\0${v.version}`}>
                    <td>{v.name}</td>
                    <td>
                      <button type="button" onClick={() => pick(v.name, v.version)}>
                        {v.version}
                      </button>
                    </td>
                    <td>{v.endpointCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      ) : matches === undefined ? (
        loading && <p class="muted">Loading…</p>
      ) : matches.length === 0 ? (
        <p class="muted">No installed software matches.</p>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Environment</th>
                <th>Package</th>
                <th>Version</th>
                <th>Publisher</th>
              </tr>
            </thead>
            <tbody>
              {matches.map((m, i) => (
                <tr key={i}>
                  <td>
                    <a href={`#/endpoints/${m.endpointId}`}>{m.hostname}</a>
                  </td>
                  <td>{m.environment}</td>
                  <td>{m.name}</td>
                  <td>{m.version}</td>
                  <td>{m.publisher ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {query && matches !== undefined && next && (
        <button type="button" disabled={loading} onClick={() => run(query, next)}>
          {loading ? "Loading…" : "Load more"}
        </button>
      )}
    </>
  );
}

/** Confirms, starts and reports one Software install of the group's id on exactly its Endpoints. */
function UpgradeGroup({
  group,
  onClose,
  onSessionEnded,
}: {
  group: SoftwareUpdateGroup;
  onClose: () => void;
  onSessionEnded: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<UpgradeSoftwareResponse | undefined>(undefined);
  const count = group.endpointIds.length;
  const headingRef = useRef<HTMLHeadingElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);

  // On mount and when the results replace the confirm view, the focused element is gone.
  useLayoutEffect(() => {
    (result ? headingRef : confirmRef).current?.focus();
  }, [result]);

  const run = async () => {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setResult(
        await api.upgradeSoftware({
          wingetId: group.wingetId,
          selection: { case: "endpoints", value: { ids: group.endpointIds } },
        }),
      );
    } catch (e) {
      if (needsLogin(e)) onSessionEnded();
      else setError(message(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      {result && (
        <h3 ref={headingRef} tabIndex={-1}>
          Upgrade {group.wingetId}
        </h3>
      )}
      <SoftwareSummary installs={result?.installs} refused={result?.refusedEndpointIds} accessLost={result?.accessLostEndpointIds} />
      {result ? (
        <div class="stack" key="result">
          <SoftwareOutcomes installs={result.installs} refused={result.refusedEndpointIds} accessLost={result.accessLostEndpointIds} />
          <div>
            <button type="button" onClick={onClose}>
              Back to results
            </button>
          </div>
        </div>
      ) : (
        <div class="stack" key="confirm">
          {error && (
            <p class="error" role="alert">
              {error}
            </p>
          )}
          <p>
            Upgrade {group.wingetId} on {count === 1 ? "1 Endpoint" : `${count} Endpoints`}?
          </p>
          <p class="muted">Offline Endpoints, and Endpoints without winget, are skipped, never queued.</p>
          <div>
            <button type="button" class="danger" ref={confirmRef} aria-disabled={busy} onClick={() => void run()}>
              {busy ? "Upgrading…" : "Upgrade"}
            </button>{" "}
            <button type="button" disabled={busy} onClick={onClose}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

type UpdatesQuery = { text: string; environment: string; groupByApplication: boolean };

function SoftwareUpdates({ onSessionEnded }: { onSessionEnded: () => void }) {
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [text, setText] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [grouped, setGrouped] = useState(false);
  const [query, setQuery] = useState<UpdatesQuery | undefined>(undefined);
  const [result, setResult] = useState<SearchSoftwareUpdatesResponse | undefined>(undefined);
  const [upgrading, setUpgrading] = useState<SoftwareUpdateGroup | undefined>(undefined);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const latest = useRef(0);
  const tableRef = useRef<HTMLDivElement>(null);

  // Closing the upgrade view removes the focused button; land on the table.
  useEffect(() => {
    if (!upgrading) tableRef.current?.focus();
  }, [upgrading]);

  const failed = (e: unknown) => {
    if (needsLogin(e)) onSessionEnded();
    else setError(message(e));
  };

  useEffect(() => {
    all(async (pageToken) => {
      const r = await api.listEnvironments({ pageToken });
      return { items: r.environments, next: r.nextPageToken };
    })
      .then(setEnvironments)
      .catch(failed);
  }, []);

  const run = (q: UpdatesQuery, pageToken: string) => {
    const id = ++latest.current;
    setLoading(true);
    setError("");
    api
      .searchSoftwareUpdates({ ...q, withEndpointIds: q.groupByApplication, pageToken })
      .then((r) => {
        if (id !== latest.current) return;
        setResult((prev) =>
          pageToken && prev ? { ...r, matches: [...prev.matches, ...r.matches] } : r,
        );
      })
      .catch((e) => {
        if (id !== latest.current) return;
        if (!pageToken) setResult(undefined);
        failed(e);
      })
      .finally(() => {
        if (id === latest.current) setLoading(false);
      });
  };

  const submit = (e: Event) => {
    e.preventDefault();
    const q = { text: text.trim(), environment: environmentId, groupByApplication: grouped };
    setQuery(q);
    setUpgrading(undefined);
    setResult(undefined);
    run(q, "");
  };

  return (
    <>
      <form class="inline" onSubmit={submit}>
        <label>
          Search
          <input value={text} onInput={(e) => setText(e.currentTarget.value)} />
        </label>
        <label>
          Environment
          <select value={environmentId} onChange={(e) => setEnvironmentId(e.currentTarget.value)}>
            <option value="">All Environments</option>
            {environments.map((env) => (
              <option key={env.id} value={env.id}>
                {env.name}
              </option>
            ))}
          </select>
        </label>
        <label class="check">
          <input
            type="checkbox"
            checked={grouped}
            onChange={(e) => setGrouped(e.currentTarget.checked)}
          />
          Group by application
        </label>
        <button type="submit" disabled={loading}>
          Search
        </button>
      </form>
      {error && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {!query ? (
        <p class="muted">Search Software updates by id or name; leave it empty for all.</p>
      ) : result === undefined ? (
        loading && <p class="muted">Loading…</p>
      ) : (query.groupByApplication ? result.groups : result.matches).length === 0 ? (
        <p class="muted">No Software updates match.</p>
      ) : upgrading ? (
        <UpgradeGroup
          group={upgrading}
          onClose={() => setUpgrading(undefined)}
          onSessionEnded={onSessionEnded}
        />
      ) : query.groupByApplication ? (
        <div class="scroll" ref={tableRef} tabIndex={-1} role="region" aria-label="Software updates">
          <table>
            <thead>
              <tr>
                <th>Id</th>
                <th>Name</th>
                <th>Endpoints</th>
                <th>Available</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {result.groups.map((g) => (
                <tr key={`${g.wingetId}\0${g.source}`}>
                  <td>{g.wingetId}</td>
                  <td>{g.name}</td>
                  <td>{g.endpointCount}</td>
                  <td>{g.newestAvailable}</td>
                  <td>
                    {g.source === "winget" && (
                      <button
                        type="button"
                        aria-label={`Upgrade on these Endpoints: ${g.wingetId}`}
                        onClick={() => setUpgrading(g)}
                      >
                        Upgrade on these Endpoints
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Environment</th>
                <th>Id</th>
                <th>Name</th>
                <th>Installed</th>
                <th>Available</th>
                <th>Reported</th>
              </tr>
            </thead>
            <tbody>
              {result.matches.map((m, i) => (
                <tr key={i}>
                  <td>
                    <a href={`#/endpoints/${m.endpointId}`}>{m.hostname}</a>
                  </td>
                  <td>{m.environment}</td>
                  <td>{m.wingetId}</td>
                  <td>{m.name}</td>
                  <td>{m.installed}</td>
                  <td>{m.available}</td>
                  <td>{m.reportedAt ? timestampDate(m.reportedAt).toLocaleString() : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {query && result?.nextPageToken && (
        <button type="button" disabled={loading} onClick={() => run(query, result.nextPageToken)}>
          {loading ? "Loading…" : "Load more"}
        </button>
      )}
      {result && (
        <p class="muted">
          {result.endpointsWithoutList} Endpoint(s) left out: no known Software updates list (no
          winget or Homebrew, or never reported).
        </p>
      )}
    </>
  );
}
