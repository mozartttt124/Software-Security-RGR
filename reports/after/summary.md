# Зведення знахідок: reports/after

| Інструмент | Знахідок | За рівнем |
|---|---|---|
| gitleaks-files | 2 | high: 2 |
| gitleaks-history | 5 | high: 5 |
| njsscan | 20 | error: 6, warning: 12, info: 2 |
| npm-audit | 5 | critical: 4, high: 1 |
| semgrep | 8 | warning: 6, info: 2 |
| **Разом** | **40** | |

Тріаж: FP: 32, TP: 8

| Інструмент | Правило / пакет | Файл:рядок | Рівень | CWE | Вердикт |
|---|---|---|---|---|---|
| gitleaks-files | generic-api-key | tests/security/lib.mjs:75 | high | CWE-798 | FP  |
| gitleaks-files | generic-api-key | tests/security/v09_credentials.test.mjs:11 | high | CWE-798 | FP  |
| gitleaks-history | private-key | app/artifacts/cert/server.key:1 | high | CWE-798 | TP T-20 |
| gitleaks-history | generic-api-key | app/config/env/development.js:6 | high | CWE-798 | TP T-20 |
| gitleaks-history | generic-api-key | app/config/env/test.js:6 | high | CWE-798 | TP T-20 |
| gitleaks-history | generic-api-key | tests/security/lib.mjs:75 | high | CWE-798 | FP  |
| gitleaks-history | generic-api-key | tests/security/v09_credentials.test.mjs:11 | high | CWE-798 | FP  |
| njsscan | node_password | app/app/routes/session.js:178 | error | CWE-798 | FP  |
| njsscan | squirrelly_template | app/app/views/layout.html:127 | error | CWE-79 | FP  |
| njsscan | squirrelly_template | app/app/views/login.html:146 | error | CWE-79 | FP  |
| njsscan | squirrelly_template | app/app/views/memos.html:32 | error | CWE-79 | FP  |
| njsscan | squirrelly_template | app/app/views/signup.html:126 | error | CWE-79 | FP  |
| njsscan | squirrelly_template | app/app/views/tutorial/layout.html:96 | error | CWE-79 | FP  |
| njsscan | node_insecure_random_generator | app/app/data/user-dao.js:49 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/data/user-dao.js:50 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/data/user-dao.js:51 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/routes/session.js:16 | warning | CWE-327 | FP  |
| njsscan | node_insecure_random_generator | app/app/routes/session.js:17 | warning | CWE-327 | FP  |
| njsscan | regex_dos | app/app/routes/session.js:165 | warning | CWE-185 | FP  |
| njsscan | node_username | app/app/routes/session.js:166 | warning | CWE-798 | FP  |
| njsscan | node_timing_attack | app/app/routes/session.js:182 | warning | CWE-208 | FP  |
| njsscan | node_username | app/app/routes/session.js:219 | warning | CWE-798 | FP  |
| njsscan | express_lfr_warning | app/app/routes/tutorial.js:10 | warning | CWE-23 | FP  |
| njsscan | express_lfr_warning | app/app/routes/tutorial.js:33 | warning | CWE-23 | FP  |
| njsscan | cookie_session_no_secure | app/server.js:75 | warning | CWE-614 | TP T-13 |
| njsscan | cookie_session_no_domain | app/server.js:75 | info | CWE-522 | FP  |
| njsscan | cookie_session_no_path | app/server.js:75 | info | CWE-522 | FP  |
| npm-audit | minimist@<=0.2.3 | app/package-lock.json:0 | critical | CWE-1321 | TP T-19(зал.) |
| npm-audit | mongodb@>=3.3.3 <7.8.0 | app/package-lock.json:0 | critical | CWE-180 | FP  |
| npm-audit | optimist@>=0.6.0 | app/package-lock.json:0 | critical |  | FP T-19 |
| npm-audit | swig@* | app/package-lock.json:0 | critical | CWE-22 | FP  |
| npm-audit | uglify-js@<2.6.0 | app/package-lock.json:0 | high | CWE-1333 | FP  |
| semgrep | html-in-template-string | app/app/routes/research.js:39 | warning | CWE-116 | FP  |
| semgrep | rgr-hardcoded-session-secret | app/config/config.js:12 | warning | CWE-798 | FP  |
| semgrep | express-cookie-session-no-domain | app/server.js:75 | warning | CWE-522 | FP  |
| semgrep | express-cookie-session-no-expires | app/server.js:75 | warning | CWE-522 | TP T-16* |
| semgrep | express-cookie-session-no-path | app/server.js:75 | warning | CWE-522 | FP  |
| semgrep | express-cookie-session-no-secure | app/server.js:75 | warning | CWE-522 | TP T-13 |
| semgrep | useless-assignment | app/app/routes/benefits.js:1 | info |  | FP  |
| semgrep | express-check-csurf-middleware-usage | app/server.js:15 | info | CWE-352 | TP T-12 |
