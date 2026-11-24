// V-05. Збережений XSS через поле firstName профілю (CWE-79, A03:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, loggedIn, USERS, uniqueName } from "./lib.mjs";

const MARK = "<script>rgrV05()</script>";

test("V-05: розмітка з імені не потрапляє в сторінки неекранованою", async () => {
    const name = uniqueName("x5");
    const c = new Client();
    await c.signup(name);
    await c.post("/profile", { firstName: MARK, lastName: "User", bankRouting: "123456#" });
    const dash = await c.get("/dashboard");
    assert.ok(!dash.body.includes(MARK), "ім'я виведено без екранування на /dashboard");
    // Та сама сторінка, яку бачить адміністратор зі списком працівників.
    const admin = await loggedIn(USERS.admin);
    const ben = await admin.get("/benefits");
    assert.ok(!ben.body.includes(MARK), "ім'я виведено без екранування адміністратору на /benefits");
});

test("V-05: звичайне ім'я зберігається й відображається (функціональна перевірка)", async () => {
    const c = new Client();
    await c.signup(uniqueName("y5"));
    const r = await c.post("/profile", { firstName: "Olena", lastName: "Koval", bankRouting: "123456#" });
    assert.ok((/Profile updated successfully/i).test(r.body), "очікуваний фрагмент відсутній");
    const dash = await c.get("/dashboard");
    assert.ok((/Olena/).test(dash.body), "очікуваний фрагмент відсутній");
});
