// V-04. Відсутній контроль доступу на рівні функцій до /benefits (CWE-862, A01:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS, withDb } from "./lib.mjs";

test("V-04: звичайний працівник не відкриває сторінку адміністратора", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.get("/benefits");
    assert.notEqual(r.status, 200, "сторінку /benefits віддано звичайному користувачу");
    assert.ok(!(/Benefit Start Date/i).test(r.body), "знайдено небажаний фрагмент");
});

test("V-04: звичайний працівник не змінює дату виплат іншого працівника", async () => {
    const before = await withDb(db => db.collection("users").findOne({ _id: USERS.user2.id }));
    const c = await loggedIn(USERS.user1);
    await c.post("/benefits", { userId: String(USERS.user2.id), benefitStartDate: "2099-12-31" },
                 { csrfFrom: "/dashboard" });
    const after = await withDb(db => db.collection("users").findOne({ _id: USERS.user2.id }));
    assert.equal(after.benefitStartDate, before.benefitStartDate, "дату виплат змінено без прав адміністратора");
});

test("V-04: адміністратор має доступ до /benefits (функціональна перевірка)", async () => {
    const c = await loggedIn(USERS.admin);
    const r = await c.get("/benefits");
    assert.equal(r.status, 200);
    assert.ok((new RegExp(USERS.user1.lastName)).test(r.body), "очікуваний фрагмент відсутній");
});
