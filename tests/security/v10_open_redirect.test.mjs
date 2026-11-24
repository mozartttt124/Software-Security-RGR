// V-10. Відкрите перенаправлення /learn?url= (CWE-601, A01:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS } from "./lib.mjs";

test("V-10: /learn не перенаправляє на сторонній домен", async () => {
    const c = await loggedIn(USERS.user1);
    for (const target of ["https://evil.example/phish", "//evil.example/phish", "https://www.khanacademy.org.evil.example/"]) {
        const r = await c.get(`/learn?url=${encodeURIComponent(target)}`);
        const loc = r.location || "";
        assert.ok(!/evil\.example/.test(loc), `перенаправлено на ${loc}`);
    }
});

test("V-10: дозволений навчальний ресурс і далі відкривається (функціональна перевірка)", async () => {
    const c = await loggedIn(USERS.user1);
    const url = "https://www.khanacademy.org/economics-finance-domain/core-finance/investment-vehicles-tutorial/ira-401ks/v/traditional-iras";
    const r = await c.get(`/learn?url=${encodeURIComponent(url)}`);
    assert.equal(r.status, 302);
    assert.equal(r.location, url);
});
