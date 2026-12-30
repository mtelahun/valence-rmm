import RFB from "@novnc/novnc";
import { render } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { api, message, needsLogin } from "./api";
import { PrivateDesktopState } from "./gen/valencermm/operator/v1/operator_pb";
import "./style.css";

const ENDED: Record<string, string> = {
  closed: "You ended the takeover.",
  stopped: "The person at the computer stopped it.",
  refused: "The person at the computer said no.",
  no_answer: "Nobody at the computer answered within 30 seconds.",
  nobody_at_screen: "Nobody is signed in at the computer's screen, so there is nothing to take over.",
  person_left: "The person signed out or switched user, or Remote Desktop took over the screen. Start again for whoever is there now.",
  idle: "No key was pressed and the pointer did not move for 30 minutes.",
  notice_failed: "The Endpoint could not show the banner or tell the people signed in, so no takeover may run.",
  start_failed: "The Endpoint did not start the takeover.",
  endpoint_lost: "The connection to the Endpoint was lost.",
  connection_lost: "The connection to the Server was lost.",
  access_lost: "You are signed out or no longer have access to this Endpoint.",
  input_overflow: "More was typed or pointed than the computer could take.",
  bad_message: "The Server did not accept a message from this page. Reload the page and try again.",
};

const PAUSED = {
  locked: "The computer is locked",
  secure_screen: "Waiting for the person at the computer: Windows is asking for permission",
};

/** X keysyms and the names of the physical keys, pressed in this order and released in reverse. */
const SEND_KEYS: [string, [number, string][]][] = [
  ["Alt+Tab", [[0xffe9, "AltLeft"], [0xff09, "Tab"]]],
  ["Windows key", [[0xffeb, "MetaLeft"]]],
  ["Escape", [[0xff1b, "Escape"]]],
  // No physical key for W: its position would be Ctrl+Z on a French keyboard. The Agent finds it in
  // the Endpoint's layout instead.
  ["Ctrl+W", [[0xffe3, "ControlLeft"], [0x77, ""]]],
  ["Print Screen", [[0xff61, "PrintScreen"]]],
];

type State = "idle" | "connecting" | "cancelling" | "asking" | "open" | "ended" | "refused";
type Screen = { monitors: number; monitor: number; pause: "none" | "locked" | "secure_screen" | "our_message"; admin_window: boolean };

/**
 * What noVNC takes in place of a WebSocket. It gets the binary frames; the text frames are the
 * Server's words to this page and never reach it.
 */
function channel(ws: WebSocket) {
  return {
    send: (data: Uint8Array<ArrayBuffer>) => ws.send(data),
    close: () => ws.close(),
    binaryType: "arraybuffer",
    protocol: "",
    get readyState() {
      return ws.readyState;
    },
    onopen: null as (() => void) | null,
    onmessage: null as ((e: { data: ArrayBuffer }) => void) | null,
    onclose: null as ((e: { code: number }) => void) | null,
    onerror: null as (() => void) | null,
  };
}

// These buttons take each other's place, so a double click's second click would land on another one.
const firstClick = (act: () => void) => (e: MouseEvent) => {
  if (e.detail <= 1) act();
};

function ConsoleTakeover({ endpointId }: { endpointId: string }) {
  const [endpoint, setEndpoint] = useState<{ hostname: string; environment: string; prompts: boolean; privateDesktop: boolean }>();
  const [signedOut, setSignedOut] = useState(false);
  const [error, setError] = useState("");
  const [state, setState] = useState<State>("idle");
  const [ending, setEnding] = useState({ reason: "", text: "" });
  const [user, setUser] = useState("");
  const [screen, setScreen] = useState<Screen>();
  const [fit, setFit] = useState(true);
  const [byCharacter, setByCharacter] = useState(false);
  const [full, setFull] = useState(false);
  const area = useRef<HTMLDivElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const status = useRef<HTMLDivElement>(null);
  const endButton = useRef<HTMLButtonElement>(null);
  const socket = useRef<WebSocket | undefined>(undefined);
  const picture = useRef<{ rfb: RFB; channel: ReturnType<typeof channel> } | undefined>(undefined);
  /** Which start this is, so that nothing late from an earlier one is listened to. */
  const attempt = useRef(0);
  /** Cancel was chosen before there was a WebSocket to say it on. */
  const cancelled = useRef(false);
  const running = state === "connecting" || state === "cancelling" || state === "asking" || state === "open";
  const pause = state === "open" ? (screen?.pause ?? "none") : "none";
  const covered = pause === "locked" || pause === "secure_screen" ? PAUSED[pause] : "";

  async function load() {
    try {
      const [ep, { environments }] = await Promise.all([api.getEndpoint({ id: endpointId }), api.listEnvironments({})]);
      const hostname = ep.hostname || "(hostname not reported yet)";
      document.title = `Console Takeover: ${hostname}`;
      setEndpoint({
        hostname,
        environment: environments.find((e) => e.id === ep.environmentId)?.name ?? "",
        prompts: ep.consoleTakeoverPrompts,
        privateDesktop: ep.privateDesktop === PrivateDesktopState.AVAILABLE,
      });
      setSignedOut(false);
      setError("");
    } catch (e) {
      if (needsLogin(e)) setSignedOut(true);
      else setError(message(e));
    }
  }

  useEffect(() => {
    void load();

    const el = box.current!;
    // Tab belongs to the remote screen, so leaving it needs a key of its own. Caught on the way
    // down, so that noVNC never sees the Enter.
    const leave = (e: KeyboardEvent) => {
      if (!(e.key === "Enter" && e.ctrlKey && e.shiftKey)) return;
      e.preventDefault();
      e.stopPropagation();
      (endButton.current ?? status.current)?.focus();
    };
    // Keys held as the screen loses focus are released elsewhere, where noVNC cannot see it. It
    // releases them all when the window loses focus, so tell it that.
    const release = () => dispatchEvent(new Event("blur"));
    const fullscreen = () => setFull(document.fullscreenElement !== null);
    el.addEventListener("keydown", leave, true);
    el.addEventListener("focusout", release);
    document.addEventListener("fullscreenchange", fullscreen);
    return () => {
      el.removeEventListener("keydown", leave, true);
      el.removeEventListener("focusout", release);
      document.removeEventListener("fullscreenchange", fullscreen);
    };
  }, []);

  // Start and End are two buttons, so the focus on the one has to be handed to the other.
  useEffect(() => {
    if (running) endButton.current?.focus();
  }, [running]);

  useEffect(() => {
    if (!running) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener("beforeunload", ask);
    return () => removeEventListener("beforeunload", ask);
  }, [running]);

  useEffect(() => {
    if (picture.current) picture.current.rfb.scaleViewport = fit;
  }, [fit]);

  function tell(msg: object) {
    if (socket.current?.readyState === WebSocket.OPEN) socket.current.send(JSON.stringify(msg));
  }

  function finish(reason: string, text = ENDED[reason] ?? "The takeover ended.") {
    attempt.current++;
    // Asked before the End button, or noVNC's canvas, goes and takes the focus with it.
    const hadFocus = document.activeElement === endButton.current || box.current?.contains(document.activeElement);
    if (picture.current) {
      const { rfb, channel } = picture.current;
      picture.current = undefined;
      rfb.disconnect();
      // noVNC waits to hear that its connection has closed.
      channel.onclose?.({ code: 1000 });
    }
    socket.current?.close();
    socket.current = undefined;
    setScreen(undefined);
    setEnding({ reason, text });
    setState("ended");
    // Not to the button: a key still being typed would start another takeover.
    if (hadFocus) status.current?.focus();
    // Access may be what was lost, and Private Desktop may have become possible.
    void load();
  }

  async function start() {
    const mine = ++attempt.current;
    setState("connecting");
    setEnding({ reason: "", text: "" });
    setError("");
    setUser("");
    setByCharacter(false);
    cancelled.current = false;
    let ticket: string;
    try {
      ({ ticket } = await api.startConsoleTakeover({ endpointId }));
    } catch (e) {
      if (document.activeElement === endButton.current) status.current?.focus();
      setState("refused");
      if (needsLogin(e)) setSignedOut(true);
      else setEnding({ reason: "", text: message(e) });
      return;
    }
    setSignedOut(false);
    if (cancelled.current) {
      // Waited for, so Start is not offered while the place is taken. The ticket expires anyway.
      await api.cancelConsoleTakeover({ ticket }).catch(() => {});
      return finish("closed");
    }
    const ws = new WebSocket(`wss://${location.host}/remote-desktop/ws/${ticket}`);
    ws.binaryType = "arraybuffer";
    socket.current = ws;
    // Cancelled while connecting.
    ws.onopen = () => {
      if (cancelled.current) tell({ type: "end" });
    };
    ws.onmessage = ({ data }: MessageEvent<ArrayBuffer | string>) => {
      if (mine !== attempt.current) return;
      if (typeof data !== "string") {
        picture.current?.channel.onmessage?.({ data });
        return;
      }
      const msg = JSON.parse(data) as { type: string; reason?: string; user?: string } & Screen;
      // Once cancelled, only the end is of interest.
      if (cancelled.current && msg.type !== "ended") return;
      if (msg.type === "asking") setState("asking");
      else if (msg.type === "started") {
        setState("open");
        setUser(msg.user ?? "");
        // Made here and now: the computer's first bytes may be the next frame.
        const raw = channel(ws);
        const rfb = new RFB(box.current!, raw);
        rfb.scaleViewport = fit;
        picture.current = { rfb, channel: raw };
        const canvas = box.current!.querySelector("canvas")!;
        // noVNC leaves it out of the tab order, which would leave no way back to it by keyboard.
        canvas.tabIndex = 0;
        canvas.setAttribute("role", "application");
        canvas.setAttribute("aria-label", "Remote screen");
        canvas.setAttribute("aria-describedby", "leave");
        canvas.focus({ preventScroll: true });
      } else if (msg.type === "state") setScreen(msg);
      else if (msg.type === "ended") finish(msg.reason ?? "");
    };
    ws.onclose = () => {
      if (mine === attempt.current) finish(cancelled.current ? "closed" : "connection_lost");
    };
  }

  function end() {
    // The Server answers with `ended`.
    if (socket.current?.readyState === WebSocket.OPEN) tell({ type: "end" });
    else {
      cancelled.current = true;
      // The button is about to be disabled.
      status.current?.focus();
      setState("cancelling");
    }
  }

  function sendKeys(keys: [number, string][]) {
    const rfb = picture.current?.rfb;
    keys.forEach(([keysym, code]) => rfb?.sendKey(keysym, code, true));
    [...keys].reverse().forEach(([keysym, code]) => rfb?.sendKey(keysym, code, false));
  }

  const says = {
    idle: "Not started.",
    connecting: "Connecting…",
    cancelling: "Cancelling…",
    asking: "Waiting for the person at the computer to agree, for up to 30 seconds.",
    open: covered
      ? `Paused. ${covered}.`
      : pause === "our_message"
        ? "Waiting for the person to answer a message."
        : user
          ? `Open: you see the screen of ${user}.`
          : "Open.",
    ended: `Ended. ${ending.text}`,
    refused: ending.text ? `Not started: ${ending.text}` : "Not started.",
  }[state];
  const tryPrivateDesktop = endpoint?.privateDesktop && (pause === "locked" || (state === "ended" && ending.reason === "nobody_at_screen"));

  return (
    <main>
      <div ref={area} class={running ? "area running" : "area"}>
        <div class="toolbar">
          <h1>
            Console Takeover: {endpoint?.hostname ?? "…"}
            {endpoint?.environment && <span class="muted"> in {endpoint.environment}</span>}
          </h1>
          <div class="actions">
            {state === "open" && (
              <>
                {screen && screen.monitors > 1 && (
                  <label>
                    Monitor{" "}
                    <select value={screen.monitor} onChange={(e) => tell({ type: "monitor", index: Number(e.currentTarget.value) })}>
                      {Array.from({ length: screen.monitors }, (_, i) => (
                        <option key={i} value={i}>{i + 1}</option>
                      ))}
                    </select>
                  </label>
                )}
                <label>
                  Size{" "}
                  <select value={fit ? "fit" : "actual"} onChange={(e) => setFit(e.currentTarget.value === "fit")}>
                    <option value="fit">Fit</option>
                    <option value="actual">Actual size</option>
                  </select>
                </label>
                <details class="send-keys">
                  <summary>Send keys</summary>
                  <div>
                    {SEND_KEYS.map(([name, keys]) => (
                      <button
                        key={name}
                        onClick={(e) => {
                          sendKeys(keys);
                          e.currentTarget.closest("details")!.open = false;
                          // Or it is left on a hidden button, and what is typed next goes nowhere.
                          picture.current?.rfb.focus({ preventScroll: true });
                        }}
                      >
                        {name}
                      </button>
                    ))}
                  </div>
                </details>
                <button
                  onClick={() => {
                    tell({ type: "keyboard", by: byCharacter ? "position" : "character" });
                    setByCharacter(!byCharacter);
                  }}
                >
                  Keyboard: by {byCharacter ? "character" : "position"}
                </button>
              </>
            )}
            {(running || full) && (
              <button onClick={firstClick(() => void (full ? document.exitFullscreen() : area.current!.requestFullscreen()))}>
                {full ? "Leave full screen" : "Full screen"}
              </button>
            )}
            {running ? (
              // A held Enter that brought the focus here must not end it.
              <button key="end" ref={endButton} class="danger" disabled={state === "cancelling"} onClick={firstClick(end)} onKeyDown={(e) => e.repeat && e.preventDefault()}>
                {state === "open" ? "End" : "Cancel"}
              </button>
            ) : (
              <button key="start" disabled={!endpoint && !error && !signedOut} onClick={firstClick(() => void start())}>
                {endpoint?.prompts ? "Ask and start" : "Start"}
              </button>
            )}
          </div>
        </div>
        <div ref={status} role="status" tabIndex={-1} class={state === "refused" ? "error" : undefined}>
          <p>{says}</p>
          {state === "open" && screen?.admin_window && <p>This window runs as administrator. Only the person at the computer can use it.</p>}
        </div>
        {tryPrivateDesktop && (
          <p>
            You can work on this computer in a{" "}
            <a href={`private-desktop.html#${endpointId}`} target="_blank">Private Desktop</a> instead.
          </p>
        )}
        {error && <p class="error" role="alert">{error}</p>}
        {signedOut && (
          <p class="error" role="alert">
            You are signed out. <a href="/" target="_blank">Sign in</a>, then start the takeover here.
          </p>
        )}
        <div class="stage" hidden={!running}>
          <div ref={box} class="screen" />
          {covered && <div class="cover" aria-hidden="true">{covered}</div>}
        </div>
        {state === "open" && <p id="leave" class="muted">Tab goes to the remote screen. To leave it, press Ctrl+Shift+Enter.</p>}
      </div>
      {!running && endpoint && (
        <p>
          {endpoint.prompts
            ? "The person at the computer is asked first, and can refuse."
            : "The person at the computer is not asked, only told."}{" "}
          They see a banner with your username, with a button that stops the takeover. Nothing seen or done is recorded. The Audit log keeps who
          opened it, when and why it ended.
        </p>
      )}
      <section aria-labelledby="limits">
        <h2 id="limits">What a takeover cannot do</h2>
        <ul>
          <li>
            A window running as administrator ignores your input, and while one is in front, so does everything else, the taskbar included. The
            person at the computer has to use it, close it or put another window in front.
          </li>
          <li>Permission prompts (UAC), the lock screen and the sign-in screen cannot be seen or used.</li>
          <li>Windows credential dialogs may ignore remote typing since the January 2026 updates.</li>
          <li>For administrative work, use Commands, a Remote Shell or a Private Desktop.</li>
        </ul>
        <p class="muted">
          The screen is drawn by noVNC 1.7.0, under the MPL-2.0 licence, unmodified:{" "}
          <a href="https://github.com/novnc/noVNC" target="_blank" rel="noreferrer">source code</a>.
        </p>
      </section>
    </main>
  );
}

// Another Endpoint's address typed over this one is a new page.
addEventListener("hashchange", () => location.reload());
render(<ConsoleTakeover endpointId={location.hash.slice(1)} />, document.getElementById("app")!);
