// Допоміжні функції регресійних тестів безпеки.
// Ціль задається змінними середовища (за замовчуванням — локальний стенд на 127.0.0.1):
//   TARGET_URL   — адреса NodeGoat            (http://127.0.0.1:4000)
//   MONGODB_URI  — БД стенда для перевірок    (mongodb://127.0.0.1:27017/nodegoat)
//   INTERNAL_URL — внутрішня служба для SSRF  (http://127.0.0.1:8081/)
import { MongoClient } from "mongodb";

export const BASE = (process.env.TARGET_URL || "http://127.0.0.1:4000").replace(/\/$/, "");
export const MONGODB_URI = process.env.MONGODB_URI || "mongodb://127.0.0.1:27017/nodegoat";
export const INTERNAL_URL = process.env.INTERNAL_URL || "http://127.0.0.1:8081/";

// Захисне обмеження: тести дозволено запускати лише проти власного стенда.
const allowedHosts = new Set(["127.0.0.1", "localhost", "web", "[::1]"]);
if (!allowedHosts.has(new URL(BASE).hostname)) {
    throw new Error(`TARGET_URL=${BASE} не є адресою власного ізольованого стенда`);
}

// Синтетичні облікові записи з artifacts/db-reset.js
export const USERS = {
    admin: { userName: "admin", password: "Admin_123", id: 1 },
    user1: { userName: "user1", password: "User1_123", id: 2, firstName: "John", lastName: "Doe" },
    user2: { userName: "user2", password: "User2_123", id: 3, firstName: "Will", lastName: "Smith" },
};

export function uniqueName(prefix = "t") {
    return `${prefix}${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}`.slice(0, 20);
}

/** HTTP-клієнт з власним «кошиком» cookie і ручною обробкою перенаправлень. */
export class Client {
    constructor() { this.cookies = new Map(); }

    cookieHeader() {
        return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    }

    storeCookies(res) {
        const list = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
        for (const sc of list) {
            const [pair] = sc.split(";");
            const i = pair.indexOf("=");
            this.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
        }
        return list;
    }

    async request(method, path, { form, headers = {} } = {}) {
        const opts = { method, redirect: "manual", headers: { ...headers } };
        const ck = this.cookieHeader();
        if (ck) opts.headers.cookie = ck;
        if (form) {
            opts.headers["content-type"] = "application/x-www-form-urlencoded";
            opts.body = new URLSearchParams(form).toString();
        }
        const res = await fetch(BASE + path, opts);
        const setCookies = this.storeCookies(res);
        const body = await res.text();
        return { status: res.status, headers: res.headers, location: res.headers.get("location"), body, setCookies };
    }

    get(path, o) { return this.request("GET", path, o); }

    /** POST форми; якщо сторінка форми містить CSRF-токен, додає його автоматично. */
    async post(path, form, { csrfFrom } = {}) {
        const page = await this.get(csrfFrom || path);
        const token = extractCsrf(page.body);
        return this.request("POST", path, { form: token ? { _csrf: token, ...form } : form });
    }

    async login({ userName, password }) {
        const res = await this.post("/login", { userName, password });
        return res;
    }

    async signup(userName, password = "Rgr_Test_2026x") {
        return this.post("/signup", {
            userName, firstName: "Test", lastName: "User", password, verify: password, email: ""
        });
    }
}

export function extractCsrf(html) {
    const m = /name="_csrf"\s+value="([^"]+)"/.exec(html || "");
    return m ? m[1] : null;
}

export async function loggedIn(user) {
    const c = new Client();
    const r = await c.login(user);
    if (r.status !== 302 || /login/.test(r.location || "")) {
        throw new Error(`Не вдалося увійти як ${user.userName}: ${r.status} ${r.location}`);
    }
    return c;
}

export async function withDb(fn) {
    const client = new MongoClient(MONGODB_URI, { serverSelectionTimeoutMS: 5000 });
    await client.connect();
    try { return await fn(client.db()); } finally { await client.close(); }
}

/** Декодує HTML-сутності (&#58; &#x3a; &colon; &amp; ...) для перевірки небезпечних схем URL. */
export function decodeEntities(s) {
    return s
        .replace(/&#x([0-9a-f]+);?/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
        .replace(/&#(\d+);?/g, (_, d) => String.fromCharCode(parseInt(d, 10)))
        .replace(/&colon;/gi, ":").replace(/&amp;/gi, "&").replace(/&quot;/gi, "\"");
}
