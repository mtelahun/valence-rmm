import { render } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import "@devolutions/iron-remote-desktop";
import type { IronError, UserInteraction } from "@devolutions/iron-remote-desktop";
import { Backend, credentialsCallback, enableServerPointer, init } from "@devolutions/iron-remote-desktop-rdp";
import { api, message, needsLogin } from "./api";
import { Blanker } from "./blanking";
import "./style.css";

/** How long each side has to say why the desktop ended, once the other has. */
const REASON_WAIT_MS = 5000;

/** `IronErrorKind`, which the package declares but does not export. */
const WRONG_PASSWORD = 1;
const LOGON_FAILURE = 2;

const NOT_BLANKED = "The page could not remove the password from what it was about to send, so it sent nothing and closed the connection.";
const NOT_ACCEPTED = "Windows did not accept the account or password.";
const CANCELLED = "You cancelled it.";
const LOST = "The desktop was closed, or the connection to it was lost or could not be made.";

const ENDED: Record<string, string> = {
  closed: "You ended the desktop. If Windows had not signed the session out, it is left locked and is signed out after 1 hour.",
  connection_lost: "The connection to the Server was lost.",
  endpoint_lost: "The connection to the Endpoint was lost.",
  idle: "Nothing was typed or clicked for 30 minutes. The session is left locked and is signed out after 1 hour.",
  access_lost: "You are signed out or no longer have access to this Endpoint.",
  notice_failed: "The Endpoint could not tell the people signed in to it, so no desktop may run.",
  refused: "Someone at the computer said no.",
  no_answer: "Nobody at the computer answered within 30 seconds.",
  nobody_at_screen: "Someone is signed in, but nobody is at the screen to agree.",
  person_left: "The person who agreed signed out.",
  person_returned: "Someone started using the computer again.",
  stopped: "Someone at the computer stopped it.",
  start_failed: "The Endpoint did not start a desktop.",
  in_use: "Someone is using this computer.",
  in_use_remotely: "Someone is using this computer through Remote Desktop.",
  remote_desktop_off: "Remote Desktop is off on this computer. The Agent never turns it on.",
  account_in_use: "Someone is signed in to the computer with this account. Use another one.",
  unknown_account: "The computer does not know this account.",
  sign_in_failed: "Windows did not sign you in: the account or password was wrong, or signing in took too long.",
  no_free_session: "Windows already has two people connected, counting the one at the screen. One of them must sign out or disconnect first.",
  input_overflow: "Too much was sent while the desktop was not reading.",
  bad_message: "The Server did not accept a message from this page. Reload the page and try again.",
};

type State = "idle" | "connecting" | "asking" | "signing" | "open" | "closing" | "ending" | "ended" | "refused";

// IronRDP reads the clipboard over and over while connected, and its own switches come too late to
// stop that. Without the API it leaves the clipboard alone.
Object.defineProperty(navigator, "clipboard", { value: undefined });

let loading: Promise<void> | undefined;

function loadIronRdp() {
  loading ??= init("WARN").catch((e) => {
    loading = undefined;
    throw e;
  });
  return loading;
}

/**
 * Has the socket that IronRDP opens to `url` send through a `Blanker`, and no other socket.
 * Returns what puts the browser's own WebSocket back.
 */
function blankSends(url: string, blanker: Blanker, opened: (socket: WebSocket) => void, failed: () => void) {
  const Native = window.WebSocket;
  window.WebSocket = class extends Native {
    #sent = Promise.resolve();

    constructor(address: string | URL, protocols?: string | string[]) {
      super(address, protocols);
      if (this.url === url) opened(this);
    }

    send(data: string | BufferSource | Blob) {
      if (this.url !== url) return super.send(data);
      // IronRDP sends Blobs, which can only be read later: the chain keeps their order.
      const bytes = new Blob([data]).arrayBuffer();
      this.#sent = this.#sent
        .then(async () => {
          const ready = blanker.push(new Uint8Array(await bytes));
          if (ready.length) super.send(ready);
        })
        .catch(() => {
          this.close();
          failed();
        });
    }
  };
  return () => {
    window.WebSocket = Native;
  };
}

/** Seconds since it appeared. Outside the status line, so it is not read out every second. */
function Elapsed() {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(timer);
  }, []);
  return <span class="muted" aria-hidden="true">{seconds}{"\u00a0"}s</span>;
}

function PrivateDesktop({ endpointId }: { endpointId: string }) {
  const [endpoint, setEndpoint] = useState<{ hostname: string; environment: string; prompts: boolean }>();
  const [signedOut, setSignedOut] = useState(false);
  const [error, setError] = useState("");
  const [state, setState] = useState<State>("idle");
  const [ending, setEnding] = useState("");
  const [account, setAccount] = useState("");
  const passwordField = useRef<HTMLInputElement>(null);
  const area = useRef<HTMLDivElement>(null);
  const status = useRef<HTMLParagraphElement>(null);
  const endButton = useRef<HTMLButtonElement>(null);
  const askEnd = useRef(() => {});
  const running = state !== "idle" && state !== "ended" && state !== "refused";
  const leaving = state === "closing" || state === "ending";

  async function load() {
    try {
      const [ep, { environments }] = await Promise.all([api.getEndpoint({ id: endpointId }), api.listEnvironments({})]);
      const hostname = ep.hostname || "(hostname not reported yet)";
      document.title = `Private desktop: ${hostname}`;
      setEndpoint({ hostname, environment: environments.find((e) => e.id === ep.environmentId)?.name ?? "", prompts: ep.privateDesktopPrompts });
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
    // IronRDP fits the picture again only when the window changes size.
    const observer = new ResizeObserver(() => dispatchEvent(new Event("resize")));
    observer.observe(area.current!);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!running) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    // Tab belongs to the desktop, so leaving it needs a key of its own. Captured, because IronRDP
    // listens on the window too.
    const leave = (e: KeyboardEvent) => {
      if (!(e.key === "Enter" && e.ctrlKey && e.shiftKey)) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      if (e.type === "keydown" && !e.repeat) void leaveDesktop();
    };
    addEventListener("beforeunload", ask);
    addEventListener("keydown", leave, true);
    addEventListener("keyup", leave, true);
    return () => {
      removeEventListener("beforeunload", ask);
      removeEventListener("keydown", leave, true);
      removeEventListener("keyup", leave, true);
    };
  }, [running]);

  // The End button is disabled while the desktop ends, and then cannot have the focus.
  useEffect(() => {
    if (leaving) status.current?.focus();
  }, [leaving]);

  async function leaveDesktop() {
    if (document.fullscreenElement) await document.exitFullscreen().catch(() => {});
    (endButton.current?.disabled === false ? endButton.current : status.current)?.focus();
  }

  async function start() {
    let password = passwordField.current!.value;
    passwordField.current!.value = "";
    // The form goes away, and the focus with it.
    status.current?.focus();
    setState("connecting");
    setEnding("");
    setError("");

    const blanker = new Blanker();
    let control: WebSocket | undefined;
    let picture: WebSocket | undefined;
    let ui: UserInteraction | undefined;
    let started = false;
    let isOpen = false;
    let endAsked = false;
    let done = false;
    let reason = ""; // What the Server said.
    let failure = ""; // What went wrong with the desktop's own connection.
    let timer: ReturnType<typeof setTimeout> | undefined;

    const sendEnd = () => {
      if (control?.readyState === WebSocket.OPEN) control.send(JSON.stringify({ type: "end" }));
    };
    const finish = (state: "ended" | "refused", why: string) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      password = "";
      askEnd.current = () => {};
      ui?.shutdown();
      picture?.close();
      control?.close();
      if (document.fullscreenElement) void document.exitFullscreen().catch(() => {});
      // Not to the button: a key still being typed would start another desktop.
      if (area.current?.contains(document.activeElement)) status.current?.focus();
      area.current?.replaceChildren();
      setEnding(why);
      setState(state);
    };
    const settle = () => {
      if (done) return;
      const why = reason === "closed" || !reason ? failure || (endAsked ? (started ? ENDED.closed : CANCELLED) : "") : (ENDED[reason] ?? "The desktop ended.");
      const end = () => {
        finish("ended", why || LOST);
        // Access may be what was lost.
        void load();
      };
      if (reason && why) return end();
      // After End the Server takes as long as Windows needs to sign out.
      if (endAsked && !reason) return;
      setState("closing");
      timer ??= setTimeout(end, REASON_WAIT_MS);
    };
    const fail = (why: string) => {
      // IronRDP also stops because Windows signs out, which is what End asked for.
      if (endAsked && why !== NOT_BLANKED) return;
      if (failure !== NOT_BLANKED) failure = why;
      settle();
    };
    const notBlanked = () => {
      picture?.close();
      ui?.shutdown();
      fail(NOT_BLANKED);
    };

    askEnd.current = () => {
      if (isOpen && !confirm("This signs you out of the computer. Unsaved work is lost.")) return;
      endAsked = true;
      sendEnd();
      setState(started ? "ending" : "closing");
    };

    const connect = async (ticket: string) => {
      const url = `wss://${location.host}/remote-desktop/rdp/${ticket}`;
      const element = Object.assign(document.createElement("iron-remote-desktop"), { module: Backend });
      element.setAttribute("scale", "fit");
      element.setAttribute("flexcenter", "true");
      const ready = new Promise<UserInteraction>((resolve) => {
        element.addEventListener("ready", (e) => resolve((e as CustomEvent<{ irgUserInteraction: UserInteraction }>).detail.irgUserInteraction));
      });
      area.current!.replaceChildren(element);
      ui = await ready;
      if (done) return;
      ui.setEnableClipboard(false);
      const { width, height } = area.current!.getBoundingClientRect();
      // RDP takes 200 to 8192, and an even width.
      const size = (length: number) => Math.min(8192, Math.max(200, Math.floor(length / 2) * 2));
      const config = ui
        .configBuilder()
        .withDestination("127.0.0.1")
        .withProxyAddress(url)
        .withAuthToken("none")
        .withDesktopSize({ width: size(width), height: size(height) })
        .withExtension(enableServerPointer(false))
        .withExtension(
          credentialsCallback(() => {
            const credentials = { username: account, password, domain: "" };
            password = "";
            return credentials;
          }),
        )
        .build();
      const restore = blankSends(url, blanker, (socket) => (picture = socket), notBlanked);
      try {
        const session = await ui.connect(config).finally(restore);
        if (done) return ui.shutdown();
        if (!blanker.blanked) return notBlanked();
        ui.setVisibility(true);
        if (!endAsked) {
          isOpen = true;
          setState("open");
          element.focus();
        }
        await session.run();
        fail(LOST);
      } catch (e) {
        const kind = (e as Partial<IronError>).kind?.();
        fail(kind === WRONG_PASSWORD || kind === LOGON_FAILURE ? NOT_ACCEPTED : LOST);
      }
    };

    let ticket: string;
    try {
      // First, because the tickets last 30 seconds.
      await loadIronRdp();
      if (endAsked) return finish("refused", CANCELLED);
      ({ ticket } = await api.startPrivateDesktop({ endpointId, account }));
    } catch (e) {
      if (needsLogin(e)) setSignedOut(true);
      finish("refused", needsLogin(e) ? "" : message(e));
      return;
    }
    setSignedOut(false);
    if (endAsked) return finish("refused", CANCELLED);
    control = new WebSocket(`wss://${location.host}/remote-desktop/ws/${ticket}`);
    control.onopen = () => {
      if (endAsked) sendEnd();
    };
    control.onmessage = ({ data }: MessageEvent<string>) => {
      const msg = JSON.parse(data) as { type: string; reason?: string; ticket?: string };
      if (msg.type === "asking") {
        if (!endAsked) setState("asking");
      } else if (msg.type === "started") {
        started = true;
        setState(endAsked ? "ending" : "signing");
        if (!endAsked) void connect(msg.ticket!);
      } else if (msg.type === "ended") {
        reason = msg.reason || "unknown";
        settle();
      }
    };
    control.onclose = () => {
      reason ||= "connection_lost";
      settle();
    };
  }

  const says = {
    idle: "Not started.",
    connecting: "Connecting…",
    asking: "Waiting for someone at the computer to agree, for up to 30 seconds.",
    signing: "Signing in. A first sign-in can take about 30 seconds.",
    open: "Connected. A first sign-in can take a while before the desktop appears.",
    closing: "Closing…",
    ending: "Signing out. This can take up to 40 seconds.",
    ended: `Ended. ${ending}`,
    refused: ending ? `Not started: ${ending}` : "Not started.",
  }[state];

  return (
    <main>
      <div class="toolbar">
        <h1>
          Private desktop: {endpoint?.hostname ?? "…"}
          {endpoint?.environment && <span class="muted"> in {endpoint.environment}</span>}
        </h1>
        {running && (
          <div class="actions">
            <button disabled={state !== "open"} onClick={() => void area.current!.requestFullscreen().catch((e) => setError(message(e)))}>
              Full screen
            </button>
            <button ref={endButton} class="danger" disabled={leaving} onClick={() => askEnd.current()}>
              {state === "open" || state === "ending" ? "End" : "Cancel"}
            </button>
          </div>
        )}
      </div>
      {!running && (
        <>
          <p>You sign in with a Windows account on this computer. Anyone signed in is told. What you do is not recorded by ValenceRMM. Windows may keep its own logs.</p>
          {endpoint?.prompts && <p>Someone signed in to this computer must agree first.</p>}
          <p>Closing this tab does not sign you out: the session stays locked with its programs running, and is signed out after 1 hour. To sign out, choose End.</p>
        </>
      )}
      {/* On one line, so that the desktop does not change size when the time goes. */}
      <div class="actions">
        <p ref={status} role="status" tabIndex={-1} class={state === "refused" ? "error" : undefined}>{says}</p>
        {state === "signing" && <Elapsed />}
      </div>
      {error && <p class="error" role="alert">{error}</p>}
      {signedOut && (
        <p class="error" role="alert">
          You are signed out. <a href="/" target="_blank">Sign in</a>, then start the desktop here.
        </p>
      )}
      {!running && (
        <form
          class="stack"
          onSubmit={(e) => {
            e.preventDefault();
            void start();
          }}
        >
          <label>
            Windows account
            <input autocomplete="off" autocapitalize="none" spellcheck={false} value={account} onInput={(e) => setAccount(e.currentTarget.value)} required />
          </label>
          <label>
            Password
            <input ref={passwordField} type="password" autocomplete="off" required />
          </label>
          <button type="submit">Start</button>
        </form>
      )}
      {/* IronRDP lets go of held keys only when the window loses the focus, not when the desktop does. */}
      <div ref={area} class="screen" hidden={!running} role="group" aria-label="Desktop" aria-describedby="leave" onFocusOut={() => dispatchEvent(new Event("blur"))} />
      {running && (
        <p id="leave" class="muted">
          Keys go to the desktop while it has the focus. Ctrl+Shift+Enter leaves it and full screen, and moves to the End button. Esc leaves full screen.
        </p>
      )}
    </main>
  );
}

// Another Endpoint's address typed over this one is a new page.
addEventListener("hashchange", () => location.reload());
render(<PrivateDesktop endpointId={location.hash.slice(1)} />, document.getElementById("app")!);
