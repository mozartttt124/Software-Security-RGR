// V-02. NoSQL-ін'єкція в оператор $where через параметр threshold (CWE-943, A03:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS } from "./lib.mjs";

test("V-02: ін'єкція в threshold не повертає розподіл інших працівників", async () => {
    const c = await loggedIn(USERS.user1);
    const inj = encodeURIComponent("1'; return 1 == '1");
    const r = await c.get(`/allocations/${USERS.user1.id}?threshold=${inj}`);
    assert.ok(!(new RegExp(USERS.user2.lastName)).test(r.body), "у відповіді є дані іншого працівника");
    assert.ok(!(/Node Goat/).test(r.body), "у відповіді є дані адміністратора");
});

test("V-02: вираз, що зациклює $where, відхиляється швидко (немає DoS)", async () => {
    const c = await loggedIn(USERS.user1);
    // sleep() обмежено 0,4 с на документ, щоб на вразливій версії не «покласти» стенд.
    const inj = encodeURIComponent("0'; sleep(400); return '1");
    const t0 = Date.now();
    await c.get(`/allocations/${USERS.user1.id}?threshold=${inj}`);
    assert.ok(Date.now() - t0 < 300, "сервер виконав sleep() у MongoDB");
});

test("V-02: числовий threshold працює як фільтр (функціональна перевірка)", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.get(`/allocations/${USERS.user1.id}?threshold=0`);
    assert.equal(r.status, 200);
    assert.ok((new RegExp(USERS.user1.lastName)).test(r.body), "очікуваний фрагмент відсутній");
});
