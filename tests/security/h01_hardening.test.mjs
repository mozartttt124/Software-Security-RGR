// Посилення конфігурації (T-18, T-20): заголовки безпеки й відсутність технічних подробиць.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "./lib.mjs";

test("H-01: відповідь не розкриває технологію і містить захисні заголовки", async () => {
    const r = await new Client().get("/login");
    assert.equal(r.headers.get("x-powered-by"), null, "є X-Powered-By");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    const csp = r.headers.get("content-security-policy") || "";
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /script-src 'self'(;|$)/, "script-src має бути без 'unsafe-inline'");
});
