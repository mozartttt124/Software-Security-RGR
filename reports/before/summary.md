# Зведення знахідок: reports/before

| Інструмент | Знахідок | За рівнем |
|---|---|---|
| gitleaks-files | 3 | high: 3 |
| gitleaks-history | 3 | high: 3 |
| njsscan | 25 | error: 7, warning: 14, info: 4 |
| npm-audit | 54 | critical: 17, high: 25, moderate: 6, low: 6 |
| semgrep | 27 | error: 10, warning: 14, info: 3 |
| **Разом** | **112** | |

Тріаж: FP: 66, TP: 46

| Інструмент | Правило / пакет | Файл:рядок | Рівень | CWE | Вердикт |
|---|---|---|---|---|---|
| gitleaks-files | private-key | app/artifacts/cert/server.key:1 | high | CWE-798 | TP T-20 |
| gitleaks-files | generic-api-key | app/config/env/development.js:6 | high | CWE-798 | TP T-20 |
| gitleaks-files | generic-api-key | app/config/env/test.js:6 | high | CWE-798 | TP T-20 |
| gitleaks-history | private-key | app/artifacts/cert/server.key:1 | high | CWE-798 | TP T-20 |
| gitleaks-history | generic-api-key | app/config/env/development.js:6 | high | CWE-798 | TP T-20 |
| gitleaks-history | generic-api-key | app/config/env/test.js:6 | high | CWE-798 | TP T-20 |
| njsscan | eval_nodejs | app/app/routes/contributions.js:32 | error | CWE-95 | TP V-01 |
| njsscan | eval_nodejs | app/app/routes/contributions.js:33 | error | CWE-95 | TP V-01 |
| njsscan | eval_nodejs | app/app/routes/contributions.js:34 | error | CWE-95 | TP V-01 |
| njsscan | express_open_redirect | app/app/routes/index.js:72 | error | CWE-601 | TP V-10 |
| njsscan | node_ssrf | app/app/routes/research.js:15 | error | CWE-918 | TP V-07 |
| njsscan | node_password | app/app/routes/session.js:61 | error | CWE-798 | FP  |
| njsscan | node_password | app/app/routes/session.js:172 | error | CWE-798 | FP  |
| njsscan | node_insecure_random_generator | app/app/data/user-dao.js:51 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/data/user-dao.js:52 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/data/user-dao.js:53 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/routes/session.js:16 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/routes/session.js:17 | warning | CWE-327 | FP  |
| njsscan | node_username | app/app/routes/session.js:60 | warning | CWE-798 | FP  |
| njsscan | regex_dos | app/app/routes/session.js:159 | warning | CWE-185 | FP  |
| njsscan | node_username | app/app/routes/session.js:160 | warning | CWE-798 | FP  |
| njsscan | node_timing_attack | app/app/routes/session.js:176 | warning | CWE-208 | FP  |
| njsscan | node_username | app/app/routes/session.js:213 | warning | CWE-798 | FP  |
| njsscan | express_lfr_warning | app/app/routes/tutorial.js:10 | warning | CWE-23 | FP  |
| njsscan | express_lfr_warning | app/app/routes/tutorial.js:33 | warning | CWE-23 | FP  |
| njsscan | cookie_session_no_samesite | app/server.js:78 | warning | CWE-1275 | TP V-08 |
| njsscan | cookie_session_no_secure | app/server.js:78 | warning | CWE-614 | TP T-13 |
| njsscan | cookie_session_default | app/server.js:78 | info | CWE-522 | TP V-08 |
| njsscan | cookie_session_no_domain | app/server.js:78 | info | CWE-522 | FP  |
| njsscan | cookie_session_no_maxage | app/server.js:78 | info | CWE-613 | TP T-16* |
| njsscan | cookie_session_no_path | app/server.js:78 | info | CWE-522 | FP  |
| npm-audit | bson@<=1.1.3 | app/package-lock.json:0 | critical | CWE-502 | FP  |
| npm-audit | flatiron@>=0.1.3 | app/package-lock.json:0 | critical |  | FP T-19 |
| npm-audit | forever@>=0.7.4 | app/package-lock.json:0 | critical |  | FP T-19 |
| npm-audit | fsevents@<=1.2.12 | app/package-lock.json:0 | critical | CWE-506,CWE-94 | FP T-19 |
| npm-audit | minimist@<=0.2.3 || 1.0.0 - 1.2.5 | app/package-lock.json:0 | critical | CWE-1321 | FP T-19 |
| npm-audit | mixin-deep@<1.3.2 | app/package-lock.json:0 | critical | CWE-88 | FP T-19 |
| npm-audit | mkdirp@0.4.1 - 0.5.1 | app/package-lock.json:0 | critical |  | FP T-19 |
| npm-audit | mongodb@<=3.1.12 | app/package-lock.json:0 | critical |  | FP  |
| npm-audit | mongodb-core@<=3.1.1 | app/package-lock.json:0 | critical |  | FP  |
| npm-audit | nconf@<=0.11.3 | app/package-lock.json:0 | critical | CWE-1321 | FP T-19 |
| npm-audit | optimist@>=0.6.0 | app/package-lock.json:0 | critical |  | TP T-19(зал.) |
| npm-audit | proxy-addr@1.1.0 - 2.0.7 | app/package-lock.json:0 | critical | CWE-290,CWE-348,CWE-697 | FP  |
| npm-audit | set-value@<=2.0.0 | app/package-lock.json:0 | critical | CWE-1321,CWE-843 | FP T-19 |
| npm-audit | swig@* | app/package-lock.json:0 | critical | CWE-22 | TP T-19(зал.) |
| npm-audit | tar@<=8.0.1 | app/package-lock.json:0 | critical | CWE-158,CWE-176,CWE-20,CWE-22,CWE-23,CWE | FP T-19 |
| npm-audit | underscore@<=1.13.7 | app/package-lock.json:0 | critical | CWE-674,CWE-770,CWE-94 | FP  |
| npm-audit | union-value@<=1.0.0 || 2.0.0 | app/package-lock.json:0 | critical |  | FP T-19 |
| npm-audit | body-parser@<=1.20.8 | app/package-lock.json:0 | high | CWE-248,CWE-405,CWE-770 | TP T-19 |
| npm-audit | brace-expansion@<=1.1.20 | app/package-lock.json:0 | high | CWE-400,CWE-407,CWE-674,CWE-770 | FP T-19 |
| npm-audit | braces@<3.0.3 | app/package-lock.json:0 | high | CWE-1050,CWE-400 | FP T-19 |
| npm-audit | broadway@<=0.3.6 | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | chokidar@1.3.0 - 2.1.8 | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | connect@2.11.1 - 3.6.4 | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | debug@<=2.6.8 || 4.0.0 - 4.3.0 | app/package-lock.json:0 | high | CWE-1333,CWE-400 | FP T-19 |
| npm-audit | decode-uri-component@<=0.5.0 | app/package-lock.json:0 | high | CWE-1176,CWE-20,CWE-400,CWE-405,CWE-407 | FP T-19 |
| npm-audit | express@<=4.21.2 || 5.0.0-alpha.1 - 5.0.0 | app/package-lock.json:0 | high | CWE-1286,CWE-601,CWE-79 | TP V-10 |
| npm-audit | finalhandler@<=1.0.5 | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | forever-monitor@* | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | helmet@0.3.0 - 3.20.1 | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | i@<0.3.7 | app/package-lock.json:0 | high | CWE-1333 | FP T-19 |
| npm-audit | ini@<1.3.6 | app/package-lock.json:0 | high | CWE-1321 | FP T-19 |
| npm-audit | kind-of@6.0.0 - 6.0.2 | app/package-lock.json:0 | high | CWE-668 | FP T-19 |
| npm-audit | marked@<=4.0.9 | app/package-lock.json:0 | high | CWE-1333,CWE-400,CWE-79 | TP V-06 |
| npm-audit | micromatch@<=4.0.7 | app/package-lock.json:0 | high | CWE-1333 | FP T-19 |
| npm-audit | minimatch@<=3.1.3 | app/package-lock.json:0 | high | CWE-1333,CWE-400,CWE-407 | FP T-19 |
| npm-audit | node-pre-gyp@* | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | path-to-regexp@<=0.1.12 | app/package-lock.json:0 | high | CWE-1333 | FP  |
| npm-audit | qs@<=6.15.5 | app/package-lock.json:0 | high | CWE-1321,CWE-20,CWE-248,CWE-703 | TP T-19 |
| npm-audit | semver@2.0.0-alpha - 5.7.1 | app/package-lock.json:0 | high | CWE-1333 | FP  |
| npm-audit | source-map-resolve@>=0.5.1 | app/package-lock.json:0 | high |  | FP T-19 |
| npm-audit | uglify-js@<2.6.0 | app/package-lock.json:0 | high | CWE-1333 | TP T-19(зал.) |
| npm-audit | y18n@<3.2.2 | app/package-lock.json:0 | high | CWE-1321,CWE-20,CWE-915 | FP T-19 |
| npm-audit | anymatch@1.2.0 - 2.0.0 | app/package-lock.json:0 | moderate |  | FP T-19 |
| npm-audit | glob@<=14.0.5 | app/package-lock.json:0 | moderate | CWE-20,CWE-693 | FP T-19 |
| npm-audit | helmet-csp@1.2.2 - 2.9.0 | app/package-lock.json:0 | moderate |  | FP T-19 |
| npm-audit | ms@<2.0.0 | app/package-lock.json:0 | moderate | CWE-1333 | FP T-19 |
| npm-audit | readdirp@2.2.0 - 2.2.1 | app/package-lock.json:0 | moderate |  | FP T-19 |
| npm-audit | rimraf@2.3.0 - 3.0.2 || 4.2.0 - 6.1.3 | app/package-lock.json:0 | moderate |  | FP T-19 |
| npm-audit | cookie@<0.7.0 | app/package-lock.json:0 | low | CWE-74 | FP  |
| npm-audit | csurf@>=1.3.0 | app/package-lock.json:0 | low |  | FP  |
| npm-audit | express-session@1.0.1 - 1.18.1 | app/package-lock.json:0 | low |  | FP  |
| npm-audit | on-headers@<1.1.0 | app/package-lock.json:0 | low | CWE-241 | FP  |
| npm-audit | send@<0.19.0 | app/package-lock.json:0 | low | CWE-79 | TP T-19 |
| npm-audit | serve-static@<=1.16.0 | app/package-lock.json:0 | low | CWE-79 | TP T-19 |
| semgrep | rgr-mongo-where-template | app/app/data/allocations-dao.js:77 | error | CWE-943 | TP V-02 |
| semgrep | rgr-plaintext-password-compare | app/app/data/user-dao.js:60 | error | CWE-256 | TP V-09 |
| semgrep | rgr-eval-of-request-input | app/app/routes/contributions.js:32 | error | CWE-95 | TP V-01 |
| semgrep | code-string-concat | app/app/routes/contributions.js:32 | error | CWE-95 | TP V-01 |
| semgrep | rgr-eval-of-request-input | app/app/routes/contributions.js:33 | error | CWE-95 | TP V-01 |
| semgrep | code-string-concat | app/app/routes/contributions.js:33 | error | CWE-95 | TP V-01 |
| semgrep | rgr-eval-of-request-input | app/app/routes/contributions.js:34 | error | CWE-95 | TP V-01 |
| semgrep | code-string-concat | app/app/routes/contributions.js:34 | error | CWE-95 | TP V-01 |
| semgrep | rgr-ssrf-user-url | app/app/routes/research.js:15 | error | CWE-918 | TP V-07 |
| semgrep | rgr-swig-autoescape-off | app/server.js:135 | error | CWE-79 | TP V-05 |
| semgrep | eval-detected | app/app/routes/contributions.js:32 | warning | CWE-95 | TP V-01 |
| semgrep | eval-detected | app/app/routes/contributions.js:33 | warning | CWE-95 | TP V-01 |
| semgrep | eval-detected | app/app/routes/contributions.js:34 | warning | CWE-95 | TP V-01 |
| semgrep | rgr-open-redirect-query | app/app/routes/index.js:72 | warning | CWE-601 | TP V-10 |
| semgrep | express-open-redirect | app/app/routes/index.js:72 | warning | CWE-601 | TP V-10 |
| semgrep | detect-redos | app/app/routes/profile.js:61 | warning | CWE-1333 | TP V-11 |
| semgrep | rgr-login-without-session-regenerate | app/app/routes/session.js:58 | warning | CWE-384 | TP V-08 |
| semgrep | rgr-hardcoded-session-secret | app/config/env/all.js:5 | warning | CWE-798 | TP T-20 |
| semgrep | express-cookie-session-default-name | app/server.js:78 | warning | CWE-522 | TP V-08 |
| semgrep | express-cookie-session-no-domain | app/server.js:78 | warning | CWE-522 | FP  |
| semgrep | express-cookie-session-no-expires | app/server.js:78 | warning | CWE-522 | FP  |
| semgrep | express-cookie-session-no-httponly | app/server.js:78 | warning | CWE-522 | TP V-08 |
| semgrep | express-cookie-session-no-path | app/server.js:78 | warning | CWE-522 | FP  |
| semgrep | express-cookie-session-no-secure | app/server.js:78 | warning | CWE-522 | TP T-13 |
| semgrep | useless-assignment | app/app/routes/benefits.js:1 | info |  | FP  |
| semgrep | useless-assignment | app/artifacts/db-reset.js:9 | info |  | FP  |
| semgrep | express-check-csurf-middleware-usage | app/server.js:15 | info | CWE-352 | TP T-12 |
