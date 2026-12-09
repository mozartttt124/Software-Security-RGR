// default app configuration
const crypto = require("crypto");
const randomSecret = (name) => {
    console.warn(`${name} не задано — використовується випадкове значення`);
    return crypto.randomBytes(32).toString("hex");
};
const port = process.env.PORT || 4000;
let db = process.env.MONGODB_URI || "mongodb://localhost:27017/nodegoat";

module.exports = {
    port,
    db,
    // Fix T-20 (CWE-798): секрети лише зі змінних середовища. Якщо змінну не задано,
    // генерується випадкове значення на час роботи процесу (сесії не переживуть перезапуск).
    cookieSecret: process.env.COOKIE_SECRET || randomSecret("COOKIE_SECRET"),
    cryptoKey: process.env.CRYPTO_KEY || randomSecret("CRYPTO_KEY"),
    cryptoAlgo: "aes256",
    hostName: "localhost",
    // Fix V-07: єдина дозволена ціль вихідних запитів модуля research.
    researchBaseUrl: process.env.RESEARCH_BASE_URL || "https://finance.yahoo.com/quote/",
    environmentalScripts: []
};

