const ResearchDAO = require("../data/research-dao").ResearchDAO;
const needle = require("needle");
const {
    environmentalScripts,
    researchBaseUrl
} = require("../../config/config");

// Fix V-07 (CWE-918): адреса вихідного запиту більше не береться із запиту.
// Базова адреса задається конфігурацією, від користувача приймається лише
// символ акції за суворим шаблоном; перенаправлення не виконуються.
const SYMBOL_RE = /^[A-Za-z0-9.]{1,10}$/;

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
}[c]));

function ResearchHandler(db) {
    "use strict";

    const researchDAO = new ResearchDAO(db);

    this.displayResearch = (req, res) => {
        const { symbol } = req.query;

        if (symbol !== undefined) {
            if (typeof symbol !== "string" || !SYMBOL_RE.test(symbol)) {
                return res.status(400).render("research", {
                    researchError: "Invalid stock symbol",
                    environmentalScripts
                });
            }
            const url = researchBaseUrl + encodeURIComponent(symbol.toUpperCase());
            return needle.get(url, { follow_max: 0, open_timeout: 3000, response_timeout: 5000 },
                (error, newResponse, body) => {
                    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
                    res.write("<h1>The following is the stock information you requested.</h1>\n\n");
                    // Тіло зовнішньої відповіді — недовірені дані: виводимо як текст.
                    if (!error && body) {
                        res.write(`<pre>${escapeHtml(Buffer.isBuffer(body) ? body.toString("utf8") : body)}</pre>`);
                    } else {
                        res.write("<p>Quote service is unavailable.</p>");
                    }
                    return res.end();
                });
        }

        return res.render("research", {
            environmentalScripts
        });
    };

}

module.exports = ResearchHandler;
