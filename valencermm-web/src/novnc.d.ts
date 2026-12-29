// noVNC ships no types: only what the Console Takeover page uses.
declare module "@novnc/novnc" {
  export default class RFB {
    constructor(target: Element, channel: object);
    scaleViewport: boolean;
    focus(options?: FocusOptions): void;
    sendKey(keysym: number, code: string, down: boolean): void;
    disconnect(): void;
  }
}
