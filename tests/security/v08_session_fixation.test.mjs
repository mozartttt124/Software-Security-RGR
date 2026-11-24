// V-08. Фіксація сесії та незахищений cookie сесії (CWE-384, CWE-1004, A07:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, USERS } from "./lib.mjs";

test("V-08: ідентифікатор сесії змінюється після входу, старий недійсний", async () => {
    const c = new Client();
    await c.get("/login");
    const before = new Map(c.cookies);
    assert.ok(before.size > 0, "сервер не видав cookie сесії до входу");
    const r = await c.login(USERS.user1);
    assert.equal(r.status, 302);
    const changed = [...before].some(([k, v]) => c.cookies.get(k) !== v);
    assert.ok(changed, "після входу використовується той самий ідентифікатор сесії");

    // Зловмисник, що знав «старий» cookie, не має доступу до кабінету жертви.
    const attacker = new Client();
    attacker.cookies = before;
    const d = await attacker.get("/dashboard");
    assert.equal(d.status, 302, "старий ідентифікатор сесії автентифікований");
});

test("V-08: cookie сесії має атрибути HttpOnly і SameSite", async () => {
    const c = new Client();
    const r = await c.get("/login");
    const sc = r.setCookies.join("\n");
    assert.match(sc, /HttpOnly/i, "немає HttpOnly");
    assert.match(sc, /SameSite=(Lax|Strict)/i, "немає SameSite");
});
