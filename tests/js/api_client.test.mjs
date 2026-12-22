import assert from "node:assert/strict";
import test from "node:test";

import { api } from "../../src/accounts_library/web_static/assets/core.js";

const answer = (status, json) => {
  globalThis.fetch = async () => ({
    ok: status < 400, status, headers: { get: () => "application/json" }, json,
  });
};
const aborted = async () => { throw Object.assign(new Error("aborted"), { name: "AbortError" }); };
const cutOff = async () => { throw new SyntaxError("Unexpected end of JSON input"); };

test("an answer that was cancelled or cut off is an error, never an empty result", async () => {
  answer(200, aborted);
  await assert.rejects(api("/api/documents"), { name: "AbortError" });
  answer(200, cutOff);
  await assert.rejects(api("/api/documents"), SyntaxError);
  answer(500, aborted);
  await assert.rejects(api("/api/documents"), { name: "AbortError" });
});

test("an error page without readable JSON still reports its status", async () => {
  answer(502, cutOff);
  await assert.rejects(api("/api/documents"), (err) => err.status === 502 && err.message === "HTTP 502");
});

test("a normal answer is returned as is", async () => {
  answer(200, async () => ({ documents: [] }));
  assert.deepEqual(await api("/api/documents"), { documents: [] });
});
