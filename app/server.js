"use strict";

const express = require("express");
const favicon = require("serve-favicon");
const bodyParser = require("body-parser");
const session = require("express-session");
// const csrf = require('csurf');
const consolidate = require("consolidate"); // Templating library adapter for Express
const swig = require("swig");
const helmet = require("helmet");
const MongoClient = require("mongodb").MongoClient; // Driver for connecting to MongoDB
const http = require("http");
const { marked } = require("marked");
const sanitizeHtml = require("sanitize-html");
const app = express(); // Web framework to handle routing requests
const routes = require("./app/routes");
const { port, db, cookieSecret } = require("./config/config"); // Application config properties
/*
// Fix for A6-Sensitive Data Exposure
// Load keys for establishing secure HTTPS connection
const fs = require("fs");
const https = require("https");
const path = require("path");
const httpsOptions = {
    key: fs.readFileSync(path.resolve(__dirname, "./artifacts/cert/server.key")),
    cert: fs.readFileSync(path.resolve(__dirname, "./artifacts/cert/server.crt"))
};
*/

MongoClient.connect(db, { useNewUrlParser: true, useUnifiedTopology: true }, (err, client) => {
    if (err) {
        console.log("Error: DB: connect");
        console.log(err);
        process.exit(1);
    }
    // Драйвер MongoDB 3.x передає клієнт, а не базу даних (оновлення T-19).
    const db = client.db();
    console.log(`Connected to the database`);

    // Fix T-18 (CWE-200, CWE-693): прибрано X-Powered-By; helmet додає
    // X-Content-Type-Options, X-Frame-Options, Referrer-Policy та CSP.
    app.disable("x-powered-by");
    app.use(helmet({
        contentSecurityPolicy: {
            useDefaults: false,
            directives: {
                defaultSrc: ["'self'"],
                scriptSrc: ["'self'"],
                styleSrc: ["'self'", "'unsafe-inline'"],
                imgSrc: ["'self'", "data:"],
                fontSrc: ["'self'"],
                objectSrc: ["'none'"],
                baseUri: ["'self'"],
                formAction: ["'self'"],
                frameAncestors: ["'none'"]
            }
        },
        crossOriginEmbedderPolicy: false,
        hsts: process.env.COOKIE_SECURE === "1"
    }));

    // Adding/ remove HTTP Headers for security
    app.use(favicon(__dirname + "/app/assets/favicon.ico"));

    // Express middleware to populate "req.body" so we can access POST variables
    app.use(bodyParser.json());
    app.use(bodyParser.urlencoded({
        // Mandatory in Express v4
        extended: false
    }));

    // Enable session management using express middleware
    // Fix V-08 (CWE-384, CWE-1004, CWE-1275): нестандартна назва cookie, HttpOnly,
    // SameSite=Lax, обмежений строк життя; Secure — коли застосунок працює за TLS.
    app.use(session({
        name: "sessionId",
        secret: cookieSecret,
        saveUninitialized: true,
        resave: false,
        rolling: true,
        cookie: {
            httpOnly: true,
            sameSite: "lax",
            maxAge: 30 * 60 * 1000,
            secure: process.env.COOKIE_SECURE === "1"
        }
    }));

    /*
    // Fix for A8 - CSRF
    // Enable Express csrf protection
    app.use(csrf());
    // Make csrf token available in templates
    app.use((req, res, next) => {
        res.locals.csrftoken = req.csrfToken();
        next();
    });
    */

    // Register templating engine
    app.engine(".html", consolidate.swig);
    app.set("view engine", "html");
    app.set("views", `${__dirname}/app/views`);
    // Fix for A5 - Security MisConfig
    // TODO: make sure assets are declared before app.use(session())
    app.use(express.static(`${__dirname}/app/assets`));


    // Fix V-06 (CWE-79, A06): marked 0.3.5 з обхідним sanitize замінено на marked 4.3.0,
    // а результат рендерингу Markdown очищується sanitize-html за білим списком
    // тегів і схем URL (лише http, https, mailto) — javascript:/data: відкидаються.
    const renderMemo = (markdown) => sanitizeHtml(marked.parse(String(markdown || "")), {
        allowedTags: sanitizeHtml.defaults.allowedTags,
        allowedAttributes: { a: ["href", "title"] },
        allowedSchemes: ["http", "https", "mailto"],
        allowProtocolRelative: false,
        transformTags: { a: sanitizeHtml.simpleTransform("a", { rel: "noopener noreferrer" }) }
    });
    app.locals.marked = renderMemo;

    // Application routes
    routes(app, db);

    // Template system setup
    // Fix V-05 (CWE-79): автоекранування swig увімкнено для всіх шаблонів;
    // довірений HTML позначається у шаблоні явно фільтром |safe.
    swig.setDefaults({
        autoescape: true
    });

    // Insecure HTTP connection
    http.createServer(app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });

    /*
    // Fix for A6-Sensitive Data Exposure
    // Use secure HTTPS protocol
    https.createServer(httpsOptions, app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });
    */

});
