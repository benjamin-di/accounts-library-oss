import assert from "node:assert/strict";
import test from "node:test";

import { changeRowsHtml, changeSentenceHtml } from "../../src/accounts_library/web_static/assets/changes.js";

const base = { action: "moved", subject: "May statement", document_id: "doc_1", account_name: "Savings", detail: "", actor: "alice", at: "2026-12-22T10:00:00Z" };
const text = (c, label) => changeSentenceHtml({ ...base, ...c }, label).replace(/<[^>]+>/g, "");

test("every change reads as one plain sentence", () => {
  assert.equal(text({ detail: "Current" }), "moved May statement from Current to Savings");
  assert.equal(text({}), "moved May statement to Savings");
  assert.equal(text({ action: "shared" }), "shared May statement in Savings");
  assert.equal(text({ action: "made_private", subject: "" }), "made a document private");
  assert.equal(text({ action: "deleted" }), "deleted May statement forever");
  assert.equal(text({ action: "deleted", actor: "system" }), "May statement was deleted forever after its time in Trash");
  assert.equal(text({ action: "member_role", subject: "bob", detail: "viewer" }, () => "Bob"), "gave Bob the role viewer");
  assert.equal(text({ action: "household_excluded" }), "excluded Savings from Household Accounts");
});

test("a document links only while it can be opened, and names are escaped", () => {
  assert.match(changeSentenceHtml({ ...base, openable: true }), /<a class="acct-link" href="\/d\/doc_1/);
  assert.doesNotMatch(changeSentenceHtml({ ...base, openable: false }), /<a /);
  const evil = changeRowsHtml([{ ...base, subject: "<img src=x>", account_name: "<b>x", actor: "<i>" }], (p) => p);
  assert.doesNotMatch(evil, /<img|<i>|<b>x/);
});
