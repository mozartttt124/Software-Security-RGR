// Імітація внутрішньої служби (на кшталт сервісу метаданих або внутрішнього API).
// Має бути доступною ЛИШЕ з мережі стенда. Усі дані синтетичні.
"use strict";
const http = require("http");

const PORT = process.env.PORT || 8081;

const server = http.createServer((req, res) => {
    // Текстова відповідь «ключ=значення», як у сервісів метаданих хмарних платформ.
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end([
        "service=internal-hr-api",
        "marker=INTERNAL-ONLY-7f3a",
        "note=synthetic data, stand only",
        `path=${req.url}`,
        "db_admin_token=SYNTHETIC-TOKEN-NOT-REAL"
    ].join("\n") + "\n");
});

// Слухаємо на всіх інтерфейсах контейнера, але контейнер підключений
// лише до внутрішньої мережі backend (див. docker-compose.yml).
server.listen(PORT, process.env.BIND || "0.0.0.0", () => {
    console.log(`internal-hr-api listening on ${PORT}`);
});
