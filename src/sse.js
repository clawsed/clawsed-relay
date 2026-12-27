"use strict";

// Minimal SSE frame parser. SSE = lines; events separated by a blank
// line. We only care about `event:` and (possibly multi-line) `data:`.
// Unknown fields (id:, retry:, comments starting `:`) are ignored, so
// the custom `event: clawsed-auth` frame is handled transparently and
// stock frames pass through unaffected (contract §5, backward compat).

class SseParser {
  constructor(onEvent) {
    this._buf = "";
    this._event = "message";
    this._data = [];
    this._onEvent = onEvent; // (eventName, dataString) => void
  }

  push(chunk) {
    this._buf += chunk;
    let idx;
    // Normalise CRLF; split on \n. A blank line dispatches the event.
    while ((idx = this._buf.indexOf("\n")) >= 0) {
      let line = this._buf.slice(0, idx);
      this._buf = this._buf.slice(idx + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);

      if (line === "") {
        this._dispatch();
        continue;
      }
      if (line.startsWith(":")) continue; // comment / heartbeat
      const colon = line.indexOf(":");
      let field, value;
      if (colon < 0) {
        field = line;
        value = "";
      } else {
        field = line.slice(0, colon);
        value = line.slice(colon + 1);
        if (value.startsWith(" ")) value = value.slice(1);
      }
      if (field === "event") this._event = value;
      else if (field === "data") this._data.push(value);
      // id:/retry: intentionally ignored
    }
  }

  _dispatch() {
    if (this._data.length === 0 && this._event === "message") {
      this._event = "message";
      return;
    }
    const name = this._event;
    const data = this._data.join("\n");
    this._event = "message";
    this._data = [];
    if (data.length > 0 || name !== "message") {
      try {
        this._onEvent(name, data);
      } catch (_) {
        /* a bad frame must never crash the relay */
      }
    }
  }
}

module.exports = { SseParser };
