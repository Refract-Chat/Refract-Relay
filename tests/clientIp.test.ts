import assert from "node:assert/strict";
import { test } from "node:test";
import { clientIpResolver } from "../src/clientIp.js";
import { readConfig } from "../src/config.js";
import { captureLogs } from "./logFixture.js";

const logs = captureLogs();
const base = { JWT_SECRET: "synthetic-test-secret-at-least-32-characters", RELAY_ISSUER: "https://relay.example.org" };

test("proxy trust uses the backend's TRUST_PROXY settings and defaults, validated at startup", () => {
  assert.deepEqual(readConfig(base).trustProxy, {
    enabled: false,
    ips: ["127.0.0.1", "::1"],
    header: "X-Forwarded-For",
  });
  assert.deepEqual(
    readConfig({
      ...base,
      TRUST_PROXY: "true",
      TRUST_PROXY_IPS: "10.5.0.0/24, 172.20.0.2,",
      TRUST_PROXY_HEADER: "CF-Connecting-IP",
    }).trustProxy,
    { enabled: true, ips: ["10.5.0.0/24", "172.20.0.2"], header: "CF-Connecting-IP" },
  );
  assert.throws(() => readConfig({ ...base, TRUST_PROXY: "yes" }), /TRUST_PROXY must/);
  // A trailing "/" must not become a /0 range that trusts every address.
  for (const entry of ["10.5.0.0/", "10.5.0.0/33", "traefik", "10.5.0.0/24/1"]) {
    assert.throws(() => readConfig({ ...base, TRUST_PROXY: "true", TRUST_PROXY_IPS: entry }), /TRUST_PROXY_IPS/);
  }
  // Unused while TRUST_PROXY is off, as in the backend.
  assert.equal(readConfig({ ...base, TRUST_PROXY_IPS: "traefik" }).trustProxy.enabled, false);
  assert.throws(() => readConfig({ ...base, TRUST_PROXY_HEADER: "X Forwarded" }), /TRUST_PROXY_HEADER/);
});

test("forwarded addresses are believed only from trusted proxies, walking back from the nearest hop", () => {
  const resolve = clientIpResolver({ enabled: true, ips: ["10.5.0.0/24", "::1"], header: "X-Forwarded-For" });
  assert.equal(resolve("203.0.113.9", { "x-forwarded-for": "198.51.100.1" }), "203.0.113.9", "untrusted peer");
  assert.equal(
    resolve("10.5.0.3", { "x-forwarded-for": "198.51.100.1, 203.0.113.7" }),
    "203.0.113.7",
    "an address the client prepended is ignored",
  );
  assert.equal(resolve("::ffff:10.5.0.3", { "x-forwarded-for": "203.0.113.7, 10.5.0.8" }), "203.0.113.7");
  assert.equal(resolve("::1", { "x-real-ip": "2001:DB8::0:1" }), "2001:db8::1");
  assert.equal(resolve("10.5.0.3", { "x-forwarded-for": "not-an-ip" }), "10.5.0.3");
  const custom = clientIpResolver({ enabled: true, ips: ["10.5.0.0/24"], header: "CF-Connecting-IP" });
  assert.equal(
    custom("10.5.0.3", { "cf-connecting-ip": "203.0.113.5", "x-forwarded-for": "203.0.113.7" }),
    "203.0.113.5",
  );
  const direct = clientIpResolver({ enabled: false, ips: ["10.5.0.0/24"], header: "X-Forwarded-For" });
  assert.equal(direct("10.5.0.3", { "x-forwarded-for": "203.0.113.7" }), "10.5.0.3");
});

test("forwarded headers from untrusted peers are reported once per peer, for a bounded number of peers", () => {
  logs.clear();
  const resolve = clientIpResolver({ enabled: false, ips: [], header: "X-Forwarded-For" });
  for (let i = 0; i < 3; i++) resolve("172.20.0.2", { "x-forwarded-for": "203.0.113.7" });
  for (let i = 0; i < 100; i++) resolve(`198.51.100.${i}`, { "x-forwarded-for": "203.0.113.7" });
  const warnings = logs.lines().filter((line) => line.event === "forwarded_ip_ignored");
  assert.equal(warnings.length, 50);
  assert.equal(warnings[0].peer, "172.20.0.2");
});
