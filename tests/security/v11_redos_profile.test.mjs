// V-11. Відмова в обслуговуванні через регулярний вираз (ReDoS) у POST /profile (CWE-1333, A04:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, uniqueName } from "./lib.mjs";

test("V-11: перевірка bankRouting не блокує сервер на спеціально підібраному рядку", async () => {
    const c = new Client();
    await c.signup(uniqueName("r11"));
    // 27 цифр без «#»: на вразливій версії — близько 1 с повернень у регулярному виразі.
    const t0 = Date.now();
    const r = await c.post("/profile", { firstName: "Test", bankRouting: "1".repeat(27) + "x" });
    const ms = Date.now() - t0;
    assert.ok(ms < 400, `обробка тривала ${ms} мс`);
    assert.ok((/does not comply/i).test(r.body), "некоректний формат має відхилятися");
});

test("V-11: коректний bankRouting приймається (функціональна перевірка)", async () => {
    const c = new Client();
    await c.signup(uniqueName("s11"));
    const r = await c.post("/profile", { firstName: "Test", bankRouting: "0123456789#" });
    assert.ok((/Profile updated successfully/i).test(r.body), "очікуваний фрагмент відсутній");
});
