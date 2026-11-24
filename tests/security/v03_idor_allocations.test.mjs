// V-03. Небезпечне пряме посилання на об'єкт /allocations/:userId (CWE-639, A01:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS } from "./lib.mjs";

test("V-03: працівник не бачить розподіл активів іншого працівника", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.get(`/allocations/${USERS.user2.id}`);
    assert.ok(!(new RegExp(USERS.user2.lastName)).test(r.body), "відображено чужий розподіл активів");
    assert.equal(r.status, 403);
});

test("V-03: власний розподіл активів доступний (функціональна перевірка)", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.get(`/allocations/${USERS.user1.id}`);
    assert.equal(r.status, 200);
    assert.ok((new RegExp(USERS.user1.lastName)).test(r.body), "очікуваний фрагмент відсутній");
});
