// Error handling middleware
// Fix T-18 (CWE-209): подробиці помилки (повідомлення, стек) лише в журнал сервера,
// користувач бачить загальну сторінку без внутрішньої інформації.
const errorHandler = (err, req, res, next) => {

    "use strict";

    console.error(err && err.message ? err.message : String(err));
    if (err && err.stack) console.error(err.stack);
    res.status(500);
    res.render("error-template", {
        error: "Internal error. Please try again later."
    });
};

module.exports = { errorHandler };
