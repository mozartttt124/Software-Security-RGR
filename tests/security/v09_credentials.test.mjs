// V-09. Зберігання паролів у відкритому вигляді (CWE-256, A02:2021) і
// перелічування облікових записів за повідомленням про помилку (CWE-204, A07:2021).
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client, withDb, uniqueName, USERS } from "./lib.mjs";

const BCRYPT = /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/;

test("V-09: пароль нового користувача зберігається як bcrypt-геш", async () => {
    const name = uniqueName("p9");
    const password = "Rgr_Test_2026x";
    await new Client().signup(name, password);
    const doc = await withDb(db => db.collection("users").findOne({ userName: name }));
    assert.ok(doc, "користувача не створено");
    assert.notEqual(doc.password, password, "пароль збережено відкритим текстом");
    assert.match(doc.password, BCRYPT);
});

test("V-09: паролі засіяних користувачів у БД не зберігаються відкритим текстом", async () => {
    const docs = await withDb(db => db.collection("users").find({ _id: { $in: [1, 2, 3] } }).toArray());
    for (const d of docs) assert.match(d.password, BCRYPT, `користувач ${d.userName}`);
});

test("V-09: повідомлення про помилку входу однакове для неіснуючого логіна й хибного пароля", async () => {
    const a = await new Client().login({ userName: uniqueName("nouser"), password: "x" });
    const b = await new Client().login({ userName: USERS.user1.userName, password: "wrong-password" });
    const msg = html => {
        const block = (/<div class="alert[^"]*alert-danger[^"]*">([\s\S]*?)<\/div>/.exec(html) || [])[1] || "";
        return block.replace(/<button[\s\S]*?<\/button>/g, "").trim();
    };
    assert.ok(msg(a.body), "немає повідомлення про помилку");
    assert.equal(msg(a.body), msg(b.body), "повідомлення розрізняються — можна перелічити логіни");
});

test("V-09: вхід із правильним паролем працює (функціональна перевірка)", async () => {
    const r = await new Client().login(USERS.user1);
    assert.equal(r.status, 302);
    assert.match(r.location, /dashboard/);
});
