import { render } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { api, message, needsLogin } from "./api";
import "./style.css";

/** The Server ends the shell on a message over 64 KiB. */
const INPUT_CHUNK = 16 * 1024;
/** The Server holds output back at 256 KiB that the page has not acknowledged. */
const ACK_EVERY = 64 * 1024;
const RESIZE_EVERY_MS = 100;

const ENDED: Record<string, string> = {
  closed: "You ended the shell.",
  connection_lost: "The connection to the Server was lost.",
  endpoint_lost: "The connection to the Endpoint was lost.",
  idle: "Nothing was typed or shown for 30 minutes.",
  access_lost: "You are signed out or no longer have access to this Endpoint.",
  notice_failed: "The Endpoint could not tell the people signed in to it, so no shell may run.",
  refused: "Someone at the computer said no.",
  no_answer: "Nobody at the computer answered within 30 seconds.",
  cannot_ask: "Someone is signed in, but the Endpoint could not ask them. Linux Endpoints cannot ask yet.",
  start_failed: "The Endpoint did not start a shell.",
  input_overflow: "Too much was typed or pasted while the shell was not reading.",
  bad_message: "The Server did not accept a message from this page. Reload the page and try again.",
};

type State = "idle" | "starting" | "asking" | "open" | "ended" | "refused";

function RemoteShell({ endpointId }: { endpointId: string }) {
  const [endpoint, setEndpoint] = useState<{ hostname: string; environment: string; prompts: boolean }>();
  const [signedOut, setSignedOut] = useState(false);
  const [error, setError] = useState("");
  const [state, setState] = useState<State>("idle");
  const [ending, setEnding] = useState("");
  const [screenReader, setScreenReader] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const status = useRef<HTMLParagraphElement>(null);
  const endButton = useRef<HTMLButtonElement>(null);
  const terminal = useRef<Terminal | undefined>(undefined);
  const socket = useRef<WebSocket | undefined>(undefined);
  const running = state === "starting" || state === "asking" || state === "open";

  async function load() {
    try {
      const [ep, { environments }] = await Promise.all([api.getEndpoint({ id: endpointId }), api.listEnvironments({})]);
      const hostname = ep.hostname || "(hostname not reported yet)";
      document.title = `Remote shell: ${hostname}`;
      setEndpoint({ hostname, environment: environments.find((e) => e.id === ep.environmentId)?.name ?? "", prompts: ep.remoteShellPrompts });
      setSignedOut(false);
      setError("");
    } catch (e) {
      if (needsLogin(e)) setSignedOut(true);
      else setError(message(e));
    }
  }

  useEffect(() => {
    void load();
  }, []);

  useEffect(() => {
    const term = new Terminal({
      // Output is not trusted, and its links could lead anywhere.
      linkHandler: { activate: () => {} },
      disableStdin: true,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(box.current!);
    fit.fit();
    terminal.current = term;

    const send = (bytes: Uint8Array<ArrayBuffer>) => {
      const ws = socket.current;
      if (ws?.readyState !== WebSocket.OPEN) return;
      for (let i = 0; i < bytes.length; i += INPUT_CHUNK) ws.send(bytes.slice(i, i + INPUT_CHUNK));
    };
    term.onData((text) => send(new TextEncoder().encode(text)));
    term.onBinary((text) => send(Uint8Array.from(text, (c) => c.charCodeAt(0))));
    term.onResize(({ cols, rows }) => tell({ type: "resize", cols, rows }));
    // Tab belongs to the shell, so leaving the terminal needs a key of its own.
    term.attachCustomKeyEventHandler((e) => {
      if (!(e.key === "Enter" && e.ctrlKey && e.shiftKey)) return true;
      e.preventDefault();
      if (e.type === "keydown") (endButton.current ?? status.current)?.focus();
      return false;
    });

    let timer: ReturnType<typeof setTimeout> | undefined;
    const observer = new ResizeObserver(() => {
      timer ??= setTimeout(() => {
        timer = undefined;
        fit.fit();
      }, RESIZE_EVERY_MS);
    });
    observer.observe(box.current!);
    return () => {
      observer.disconnect();
      clearTimeout(timer);
      term.dispose();
    };
  }, []);

  useEffect(() => {
    if (!running) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener("beforeunload", ask);
    return () => removeEventListener("beforeunload", ask);
  }, [running]);

  function tell(msg: object) {
    if (socket.current?.readyState === WebSocket.OPEN) socket.current.send(JSON.stringify(msg));
  }

  async function start() {
    const term = terminal.current!;
    setState("starting");
    setEnding("");
    setError("");
    let ticket: string;
    try {
      ({ ticket } = await api.startRemoteShell({ endpointId }));
    } catch (e) {
      setState("refused");
      if (needsLogin(e)) setSignedOut(true);
      else setEnding(message(e));
      return;
    }
    setSignedOut(false);
    term.reset();
    const ws = new WebSocket(`wss://${location.host}/remote-shell/ws/${ticket}`);
    ws.binaryType = "arraybuffer";
    socket.current = ws;
    let received = 0;
    let shown = 0;
    let acknowledged = 0;
    let done = false;

    const finish = (why: string) => {
      if (done) return;
      done = true;
      term.options.disableStdin = true;
      setEnding(why);
      setState("ended");
      // Not to the button: a key still being typed would start another shell.
      if (box.current?.contains(document.activeElement)) status.current?.focus();
      // Access may be what was lost.
      void load();
    };
    ws.onopen = () => tell({ type: "resize", cols: term.cols, rows: term.rows });
    ws.onmessage = ({ data }: MessageEvent<ArrayBuffer | string>) => {
      if (typeof data !== "string") {
        received += data.byteLength;
        term.write(new Uint8Array(data), () => {
          shown += data.byteLength;
          if (ws !== socket.current || (shown - acknowledged < ACK_EVERY && shown < received)) return;
          tell({ type: "ack", bytes: shown - acknowledged });
          acknowledged = shown;
        });
        return;
      }
      const msg = JSON.parse(data) as { type: string; reason?: string; exit_code?: number };
      if (msg.type === "asking") setState("asking");
      else if (msg.type === "started") {
        setState("open");
        term.options.disableStdin = false;
        term.focus();
      } else if (msg.type === "ended") {
        const code = msg.exit_code === undefined ? "" : ` with exit code ${msg.exit_code}`;
        finish(msg.reason === "exited" ? `The shell exited${code}.` : (ENDED[msg.reason ?? ""] ?? "The shell ended."));
      }
    };
    ws.onclose = () => finish(ENDED.connection_lost);
  }

  function end() {
    if (socket.current?.readyState === WebSocket.OPEN) tell({ type: "end" });
    else socket.current?.close();
  }

  const says = {
    idle: "Not started.",
    starting: "Starting…",
    asking: "Waiting for someone at the computer to agree, for up to 30 seconds.",
    open: "Open.",
    ended: `Ended. ${ending}`,
    refused: ending ? `Not started: ${ending}` : "Not started.",
  }[state];

  return (
    <main>
      <div class="toolbar">
        <h1>
          Remote shell: {endpoint?.hostname ?? "…"}
          {endpoint?.environment && <span class="muted"> in {endpoint.environment}</span>}
        </h1>
        <div class="actions">
          <label>
            <input
              type="checkbox"
              checked={screenReader}
              onChange={(e) => {
                setScreenReader(e.currentTarget.checked);
                terminal.current!.options.screenReaderMode = e.currentTarget.checked;
              }}
            />{" "}
            Screen reader support
          </label>
          {running ? (
            <button ref={endButton} class="danger" onClick={end}>{state === "asking" ? "Cancel" : "End shell"}</button>
          ) : (
            <button onClick={() => void start()}>{endpoint?.prompts ? "Ask and start" : state === "ended" ? "Start a new shell" : "Start shell"}</button>
          )}
        </div>
      </div>
      <p>Runs as root/SYSTEM. {endpoint?.prompts ? "Someone signed in to this computer must agree first, and all of them are told." : "Anyone signed in to this computer is told."} What you type is not recorded.</p>
      <p ref={status} role="status" tabIndex={-1} class={state === "refused" ? "error" : undefined}>{says}</p>
      {error && <p class="error" role="alert">{error}</p>}
      {signedOut && (
        <p class="error" role="alert">
          You are signed out. <a href="/" target="_blank">Sign in</a>, then start the shell here.
        </p>
      )}
      <div ref={box} class="screen" role="group" aria-label="Terminal" aria-describedby="leave" />
      <p id="leave" class="muted">Tab goes to the shell. To leave the terminal, press Ctrl+Shift+Enter.</p>
    </main>
  );
}

// Another Endpoint's address typed over this one is a new page.
addEventListener("hashchange", () => location.reload());
render(<RemoteShell endpointId={location.hash.slice(1)} />, document.getElementById("app")!);
