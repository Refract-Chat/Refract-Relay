import { createHash } from "node:crypto";

export const LOG_LEVELS = ["debug", "info", "warn", "error"] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];
type LogFields = Record<string, unknown>;
export interface LogEntry {
  time: Date;
  level: LogLevel;
  event: string;
  fields: LogFields;
}
type LogWriter = (entry: LogEntry) => void;

/** Anything but production logs at debug, which adds provider error text that may echo request values. */
export const defaultLogLevel = (env: NodeJS.ProcessEnv = process.env): LogLevel =>
  env.NODE_ENV === "production" ? "info" : "debug";

const COLORS: Record<LogLevel, string> = { debug: "\x1b[90m", info: "\x1b[36m", warn: "\x1b[33m", error: "\x1b[31m" };
const DIM = "\x1b[2m";
const BOLD = "\x1b[1m";
const RESET = "\x1b[0m";

function formatValue(value: unknown): string {
  const text = Array.isArray(value)
    ? value.map((item) => (typeof item === "object" && item !== null ? JSON.stringify(item) : String(item))).join(",")
    : typeof value === "object" && value !== null
      ? JSON.stringify(value)
      : String(value);
  // Quote only when needed, so ids, codes and paths stay easy to read and copy.
  return /^[^\s"=]+$/.test(text) ? text : JSON.stringify(text);
}

/** Nested objects become dotted keys (`providers.fcm=true`); empty values are left out. */
function formatFields(fields: LogFields, prefix = ""): string[] {
  return Object.entries(fields).flatMap(([key, value]) => {
    if (value === undefined || (Array.isArray(value) && !value.length)) return [];
    if (typeof value === "object" && value !== null && !Array.isArray(value)) {
      return formatFields(value as LogFields, `${prefix}${key}.`);
    }
    return [`${prefix}${key}=${formatValue(value)}`];
  });
}

/** `2026-01-01T12:00:00.000Z WARN  fcm_send_failed code=… fields=…`, coloured when written to a terminal. */
export function formatLogEntry({ time, level, event, fields }: LogEntry, color = false): string {
  const paint = (style: string, text: string) => (color ? `${style}${text}${RESET}` : text);
  return [
    paint(DIM, time.toISOString()),
    paint(COLORS[level], level.toUpperCase().padEnd(5)),
    paint(BOLD, event),
    ...formatFields(fields),
  ].join(" ");
}

let threshold = LOG_LEVELS.indexOf(defaultLogLevel());
let writer: LogWriter = (entry) => {
  const stream = entry.level === "warn" || entry.level === "error" ? process.stderr : process.stdout;
  stream.write(formatLogEntry(entry, stream.isTTY && !process.env.NO_COLOR) + "\n");
};

export function configureLogging(level: LogLevel): void {
  threshold = LOG_LEVELS.indexOf(level);
}

export const isDebugLogging = () => threshold === 0;

/** Unexpected library errors may embed connection credentials in their messages, even at debug level. */
export function describeUnexpectedError(error: unknown): LogFields {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return {
    error: error instanceof Error ? error.name : typeof error,
    code: typeof code === "string" ? code : undefined,
  };
}

/** Redirect log entries (tests capture them); returns a function that restores the previous writer. */
export function setLogWriter(next: LogWriter): () => void {
  const previous = writer;
  writer = next;
  return () => {
    writer = previous;
  };
}

function write(level: LogLevel, event: string, fields: LogFields = {}) {
  if (LOG_LEVELS.indexOf(level) < threshold) return;
  writer({ time: new Date(), level, event, fields });
}

// One line per event. Callers log event names, codes and ids: never push tokens, notification text or secrets.
export const log = {
  debug: (event: string, fields?: LogFields) => write("debug", event, fields),
  info: (event: string, fields?: LogFields) => write("info", event, fields),
  warn: (event: string, fields?: LogFields) => write("warn", event, fields),
  error: (event: string, fields?: LogFields) => write("error", event, fields),
};

/** Correlates one device's log lines without writing its push token. */
export const tokenFingerprint = (token: string) => createHash("sha256").update(token).digest("hex").slice(0, 12);
