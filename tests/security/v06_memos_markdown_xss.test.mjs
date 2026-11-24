// V-06. Збережений XSS у нотатках через вразливу бібліотеку marked 0.3.5
// (CWE-79, CWE-1395, A06:2021; GHSA-8c63-7p6q-9q4w та ін.).
import { test } from "node:test";
import assert from "node:assert/strict";
import { loggedIn, USERS, decodeEntities } from "./lib.mjs";

const PAYLOADS = [
    // Обхід sanitize у marked 0.3.5: сутність без «;» браузер декодує як «:».
    "[rgr-a](javascript&#58this;rgrV06a(&#41;)",
    "[rgr-b](javascript&#58this;rgrV06b&#40;&#41;)",
    "[rgr-c](data:text/html;base64,PHNjcmlwdD5yZ3JWMDZjKCk8L3NjcmlwdD4=)",
];

test("V-06: нотатки не містять посилань з небезпечними схемами", async () => {
    const c = await loggedIn(USERS.user1);
    for (const memo of PAYLOADS) await c.post("/memos", { memo });
    const r = await c.get("/memos");
    const hrefs = [...r.body.matchAll(/href\s*=\s*"([^"]*)"/gi)].map(m => decodeEntities(m[1]).trim().toLowerCase());
    const bad = hrefs.filter(h => /^(javascript|data|vbscript):/.test(h));
    assert.deepEqual(bad, [], `знайдено небезпечні посилання: ${bad.join(" | ")}`);
    assert.ok(!(/<script>rgrV06/i).test(r.body), "знайдено небажаний фрагмент");
});

test("V-06: Markdown у нотатках і далі форматується (функціональна перевірка)", async () => {
    const c = await loggedIn(USERS.user1);
    const r = await c.post("/memos", { memo: "**rgr-bold** [rgr-link](https://example.org/)" });
    assert.ok((/<strong>rgr-bold<\/strong>/).test(r.body), "очікуваний фрагмент відсутній");
    assert.ok((/href="https:\/\/example\.org\/"/).test(r.body), "очікуваний фрагмент відсутній");
});
