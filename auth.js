
const jwt = require("jsonwebtoken");
const pool = require("../database");

// =====================================
// VERIFY LOGIN TOKEN AND ACCOUNT STATUS
// =====================================

async function authenticateToken(req, res, next) {
    const authHeader = req.headers.authorization;
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            status: "error",
            message: "Please log in to continue."
        });
    }

    try {
        const account = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        // Check if account still exists and is active.
        const result = await pool.query(
            `SELECT id, username, role
             FROM accounts
             WHERE id = $1
             AND is_deleted = FALSE`,
            [account.id]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                status: "error",
                message: "This account is no longer active."
            });
        }

        req.account = result.rows[0];
        next();

    } catch (error) {
        if (error.name === "JsonWebTokenError" ||
            error.name === "TokenExpiredError") {
            return res.status(403).json({
                status: "error",
                message: "Invalid or expired login session."
            });
        }

        console.error("Authentication error:", error.message);

        return res.status(500).json({
            status: "error",
            message: "Unable to verify account."
        });
    }
}

// =====================================
// ADMIN ACCESS ONLY
// =====================================

function requireAdmin(req, res, next) {
    if (!req.account || req.account.role !== "admin") {
        return res.status(403).json({
            status: "error",
            message: "Admin access required."
        });
    }

    next();
}

// =====================================
// EXPORT FUNCTIONS
// =====================================

module.exports = {
    authenticateToken,
    requireAdmin
};
