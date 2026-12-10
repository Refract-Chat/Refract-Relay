import assert from "node:assert/strict";
import { test } from "node:test";
import { formatLogEntry, type LogEntry } from "../src/log.js";

test("log lines are plain key=value text, quoting only the values that need it", () => {
  const entry: LogEntry = {
    time: new Date("2026-01-01T12:00:00.000Z"),
    level: "warn",
    event: "fcm_send_failed",
    fields: {
      code: "messaging/invalid-argument",
      httpStatus: 400,
      fields: ["message.token", "message.android.ttl"],
      none: [],
      skipped: undefined,
      providers: { fcm: true, apns: false },
      message: 'Invalid "ttl" value',
      projectId: null,
    },
  };
  assert.equal(
    formatLogEntry(entry),
    "2026-01-01T12:00:00.000Z WARN  fcm_send_failed code=messaging/invalid-argument httpStatus=400 " +
      'fields=message.token,message.android.ttl providers.fcm=true providers.apns=false message="Invalid \\"ttl\\" value" ' +
      "projectId=null",
  );
  assert.match(formatLogEntry(entry, true), /\x1b\[33mWARN /, "terminals get a coloured level");
});
