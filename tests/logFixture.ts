import { formatLogEntry, setLogWriter, type LogEntry } from "../src/log.js";

/** Collect the relay's log entries, keeping them out of test output, until `restore` runs. */
export function captureLogs() {
  const entries: LogEntry[] = [];
  const restore = setLogWriter((entry) => entries.push(entry));
  return {
    /** Each entry as `{ level, event, ...fields }`. */
    lines: () => entries.map(({ level, event, fields }) => ({ level, event, ...fields }) as Record<string, any>),
    /** Exactly what an operator would read. */
    text: () => entries.map((entry) => formatLogEntry(entry)).join("\n"),
    clear: () => {
      entries.length = 0;
    },
    restore,
  };
}
