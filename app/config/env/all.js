// default app configuration
const port = process.env.PORT || 4000;
let db = process.env.MONGODB_URI || "mongodb://localhost:27017/nodegoat";

module.exports = {
    port,
    db,
    cookieSecret: "session_cookie_secret_key_here",
    cryptoKey: "a_secure_key_for_crypto_here",
    cryptoAlgo: "aes256",
    hostName: "localhost",
    // Fix V-07: єдина дозволена ціль вихідних запитів модуля research.
    researchBaseUrl: process.env.RESEARCH_BASE_URL || "https://finance.yahoo.com/quote/",
    environmentalScripts: []
};

