#!/usr/bin/env node
// Fix V-09: одноразова міграція наявних облікових записів —
// кожен пароль, збережений відкритим текстом, замінюється bcrypt-гешем.
// Запуск: MONGODB_URI=mongodb://mongo:27017/nodegoat node artifacts/migrate-passwords.js
"use strict";
const { MongoClient } = require("mongodb");
const bcrypt = require("bcryptjs");
const { db: uri } = require("../config/config");

MongoClient.connect(uri, { useNewUrlParser: true, useUnifiedTopology: true }, async (err, client) => {
    if (err) { console.error("connect error"); process.exit(1); }
    const users = client.db().collection("users");
    let migrated = 0;
    for (const u of await users.find({}).toArray()) {
        if (typeof u.password === "string" && !u.password.startsWith("$2")) {
            await users.updateOne({ _id: u._id }, { $set: { password: bcrypt.hashSync(u.password, 10) } });
            migrated += 1;
        }
    }
    console.log(`migrated ${migrated} account(s)`);
    await client.close();
});
