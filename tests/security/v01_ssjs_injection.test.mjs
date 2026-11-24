// V-01. Ін'єкція серверного JavaScript через eval() у POST /contributions (CWE-95, A03:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS } from "./lib.mjs";

test("V-01: вираз у полі внеску не виконується на сервері", async () => {
    const c = await loggedIn(USERS.user1);
    // Нешкідливий маркер: якщо eval() виконає вираз, сервер додасть власний заголовок.
    const payload = "(function(){res.setHeader('X-RGR-V01','executed');return 1})()";
    const r = await c.post("/contributions", { preTax: payload, afterTax: "1", roth: "1" });
    assert.equal(r.headers.get("x-rgr-v01"), null, "сервер виконав JavaScript із поля форми");
    assert.ok((/Invalid contribution percentages/).test(r.body), "некоректне значення має відхилятися валідацією");
});

test("V-01: коректні числові внески й далі зберігаються (функціональна перевірка)", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.post("/contributions", { preTax: "2", afterTax: "3", roth: "4" });
    assert.equal(r.status, 200);
    assert.ok((/Contributions updated successfully/i).test(r.body), "очікуваний фрагмент відсутній");
});
