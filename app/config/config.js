const path = require("path");
const util = require("util");

const finalEnv = process.env.NODE_ENV || "development";

const allConf = require(path.resolve(__dirname + "/../config/env/all.js"));
const envConf = require(path.resolve(__dirname + "/../config/env/" + finalEnv.toLowerCase() + ".js")) || {};

const config = { ...allConf, ...envConf };

// Fix T-20: конфігурація виводиться в журнал без секретів.
const redacted = { ...config, cookieSecret: "***", cryptoKey: "***", zapApiKey: config.zapApiKey ? "***" : undefined };
console.log(`Current Config:`);
console.log(util.inspect(redacted, false, null));

module.exports = config;
