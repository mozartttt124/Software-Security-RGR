const AllocationsDAO = require("../data/allocations-dao").AllocationsDAO;
const {
    environmentalScripts
} = require("../../config/config");

function AllocationsHandler(db) {
    "use strict";

    const allocationsDAO = new AllocationsDAO(db);

    this.displayAllocations = (req, res, next) => {
        // Fix V-03 (CWE-639): ідентифікатор власника береться із сесії. Параметр
        // маршруту лише порівнюється з ним; чужий ідентифікатор — відмова 403.
        const userId = req.session.userId;
        if (String(req.params.userId) !== String(userId)) {
            return res.status(403).render("allocations", {
                userId,
                allocations: [],
                environmentalScripts
            });
        }
        const {
            threshold
        } = req.query;

        // Fix V-02: threshold приймається лише як ціле число 0–99.
        if (threshold !== undefined && threshold !== "" &&
            !(typeof threshold === "string" && /^\d{1,2}$/.test(threshold))) {
            return res.status(400).render("allocations", {
                userId,
                allocations: [],
                environmentalScripts
            });
        }

        allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
            if (err) return next(err);
            return res.render("allocations", {
                userId,
                allocations,
                environmentalScripts
            });
        });
    };
}

module.exports = AllocationsHandler;
