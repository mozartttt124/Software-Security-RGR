// V-07. Підробка серверних запитів (SSRF) у /research (CWE-918, A10:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS, INTERNAL_URL } from "./lib.mjs";

test("V-07: сервер не звертається до адреси, заданої користувачем", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.get(`/research?symbol=x&url=${encodeURIComponent(INTERNAL_URL)}`);
    assert.ok(!(/INTERNAL-ONLY-7f3a/).test(r.body), "у відповідь потрапили дані внутрішньої служби");
});

test("V-07: некоректний символ акції відхиляється", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.get(`/research?symbol=${encodeURIComponent("../../admin")}`);
    assert.equal(r.status, 400);
});
