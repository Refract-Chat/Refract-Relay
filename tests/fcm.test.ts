import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ConfigurationError } from "../src/config.js";
import { configureLogging, defaultLogLevel } from "../src/log.js";
import { describeFcmFailure, loadServiceAccount } from "../src/providers/fcm.js";

test("the FCM service-account key is checked at startup without echoing its contents", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "refract-fcm-test-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const key = {
    type: "service_account",
    project_id: "synthetic-project",
    client_email: "relay@synthetic-project.iam.gserviceaccount.com",
    private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
  const write = async (name: string, contents: unknown) => {
    const file = join(directory, name);
    await writeFile(file, typeof contents === "string" ? contents : JSON.stringify(contents));
    return file;
  };
  const rejects = (file: string, pattern: RegExp, projectId?: string) =>
    assert.throws(
      () => loadServiceAccount(file, projectId),
      (error) =>
        error instanceof ConfigurationError && pattern.test(error.message) && !/PRIVATE KEY/.test(error.message),
    );

  rejects(join(directory, "missing.json"), /missing\.json does not exist/);
  rejects(await write("truncated.json", JSON.stringify(key).slice(0, -10)), /not valid JSON/);
  rejects(await write("google-services.json", { project_info: { project_id: "x" }, client: [] }), /google-services/);
  rejects(await write("user.json", { ...key, type: "authorized_user" }), /service_account/);
  rejects(await write("no-email.json", { ...key, client_email: "" }), /client_email/);
  rejects(await write("bad-key.json", { ...key, private_key: "not a key" }), /private_key/);
  const valid = await write("key.json", key);
  rejects(valid, /FCM_PROJECT_ID/, "another-project");
  const loaded = loadServiceAccount(valid, "synthetic-project");
  assert.equal(loaded.projectId, "synthetic-project");
  assert.equal(loaded.clientEmail, key.client_email);
  assert.equal(loaded.path, valid);
});

test("FCM rejections log codes and field names, adding FCM's text only at debug with the token redacted", (t) => {
  const token = "synthetic-device:APA91b-token";
  const field = "message.android.restricted_package_name";
  const failure = Object.assign(new Error(`Request for ${token} contains an invalid argument.`), {
    code: "messaging/invalid-argument",
    httpResponse: {
      status: 400,
      data: {
        error: {
          status: "INVALID_ARGUMENT",
          details: [
            { "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError", errorCode: "INVALID_ARGUMENT" },
            {
              "@type": "type.googleapis.com/google.rpc.BadRequest",
              fieldViolations: [{ field, description: `Not the package registered for ${token}` }],
            },
          ],
        },
      },
    },
  });
  t.after(() => configureLogging(defaultLogLevel()));
  configureLogging("info");
  assert.deepEqual(describeFcmFailure(failure, token), {
    code: "messaging/invalid-argument",
    httpStatus: 400,
    status: "INVALID_ARGUMENT",
    fcmErrorCode: "INVALID_ARGUMENT",
    fields: [field],
  });
  configureLogging("debug");
  const detailed = describeFcmFailure(failure, token);
  assert.equal(detailed.message, "Request for [token] contains an invalid argument.");
  assert.deepEqual(detailed.violations, [`${field}: Not the package registered for [token]`]);
  assert.equal(JSON.stringify(detailed).includes(token), false);
  // Credential and network failures have no HTTP body; their code is still reported.
  assert.equal(describeFcmFailure({ code: "app/invalid-credential" }, token).code, "app/invalid-credential");
});
