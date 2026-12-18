
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const pool = require("./database");

const {
    authenticateToken,
    requireAdmin
} = require("./middleware/auth");

const app = express();

// =====================================
// SERVER CONFIGURATION
// =====================================

app.use(cors());
app.use(express.json());

if (!process.env.JWT_SECRET) {
    console.error("ERROR: JWT_SECRET is missing in .env");
    process.exit(1);
}

const PORT = process.env.PORT || 3000;

// =====================================
// HOME ROUTE
// =====================================

app.get("/", (req, res) => {
    res.json({
        status: "success",
        message: "ECOPOINT Backend is Running!"
    });
});

// =====================================
// DATABASE HEALTH CHECK
// =====================================

app.get("/api/health", async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT NOW() AS server_time"
        );

        res.json({
            status: "success",
            message: "ECOPOINT Backend connected to PostgreSQL!",
            database: "ecopoint_db",
            serverTime: result.rows[0].server_time
        });

    } catch (error) {
        console.error("Database error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Database connection failed."
        });
    }
});

// =====================================
// USER REGISTRATION
// ALLOW REUSE OF DELETED USERNAMES
// =====================================

app.post("/api/auth/register", async (req, res) => {
    let client;
    let transactionStarted = false;

    try {
        const { username, password, full_name } = req.body;

        if (!username || !password || !full_name) {
            return res.status(400).json({
                status: "error",
                message: "Username, password, and full name are required."
            });
        }

        const cleanUsername = String(username)
            .trim()
            .toUpperCase();

        const cleanName = String(full_name).trim();

        if (!/^[A-Z0-9_]{3,30}$/.test(cleanUsername)) {
            return res.status(400).json({
                status: "error",
                message: "Username must be 3-30 characters and contain only letters, numbers, or underscores."
            });
        }

        if (String(password).length < 8) {
            return res.status(400).json({
                status: "error",
                message: "Password must contain at least 8 characters."
            });
        }

        if (cleanName.length < 2 || cleanName.length > 100) {
            return res.status(400).json({
                status: "error",
                message: "Please enter a valid full name."
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        client = await pool.connect();

        await client.query("BEGIN");
        transactionStarted = true;

        // Check only ACTIVE accounts.
        // Deleted accounts will not block username reuse.
        const existingAccount = await client.query(
            `SELECT id
             FROM accounts
             WHERE LOWER(username) = LOWER($1)
             AND is_deleted = FALSE`,
            [cleanUsername]
        );

        if (existingAccount.rows.length > 0) {
            await client.query("ROLLBACK");
            transactionStarted = false;

            return res.status(409).json({
                status: "error",
                message: "Username is already registered."
            });
        }

        // Create a NEW account.
        // The old deleted account and its history remain unchanged.
        const accountResult = await client.query(
            `INSERT INTO accounts
                (username, password_hash, full_name, role)
             VALUES ($1, $2, $3, 'user')
             RETURNING id, username, full_name, role`,
            [cleanUsername, passwordHash, cleanName]
        );

        const account = accountResult.rows[0];

        // Create a NEW recycling profile for the new account.
        await client.query(
            `INSERT INTO users
                (rfid_uid, full_name, account_id)
             VALUES (NULL, $1, $2)`,
            [cleanName, account.id]
        );

        await client.query("COMMIT");
        transactionStarted = false;

        res.status(201).json({
            status: "success",
            message: "Registration successful!",
            data: account
        });

    } catch (error) {
        if (client && transactionStarted) {
            try {
                await client.query("ROLLBACK");
            } catch (rollbackError) {
                console.error(
                    "Registration rollback error:",
                    rollbackError.message
                );
            }
        }

        if (
            error.code === "23505" &&
            error.constraint === "accounts_username_active_unique"
        ) {
            return res.status(409).json({
                status: "error",
                message: "Username is already registered."
            });
        }

        console.error("Registration error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to register account."
        });

    } finally {
        if (client) client.release();
    }
});

// =====================================
// LOGIN
// =====================================

app.post("/api/auth/login", async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                status: "error",
                message: "Username and password are required."
            });
        }

        const cleanUsername = String(username)
            .trim()
            .toUpperCase();

        const result = await pool.query(
            `SELECT
                id,
                username,
                password_hash,
                full_name,
                role
             FROM accounts
             WHERE username = $1
             AND is_deleted = FALSE`,
            [cleanUsername]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                status: "error",
                message: "Invalid username or password."
            });
        }

        const account = result.rows[0];

        const passwordMatch = await bcrypt.compare(
            password,
            account.password_hash
        );

        if (!passwordMatch) {
            return res.status(401).json({
                status: "error",
                message: "Invalid username or password."
            });
        }

        const token = jwt.sign(
            {
                id: account.id,
                username: account.username,
                role: account.role
            },
            process.env.JWT_SECRET,
            {
                expiresIn: process.env.JWT_EXPIRES_IN || "1d"
            }
        );

        res.json({
            status: "success",
            message: "Login successful!",
            token,
            data: {
                id: account.id,
                username: account.username,
                full_name: account.full_name,
                role: account.role
            }
        });

    } catch (error) {
        console.error("Login error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to log in."
        });
    }
});

// =====================================
// CURRENT LOGGED-IN ACCOUNT
// =====================================

app.get(
    "/api/auth/me",
    authenticateToken,
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    id,
                    username,
                    full_name,
                    role,
                    created_at
                 FROM accounts
                 WHERE id = $1
                 AND is_deleted = FALSE`,
                [req.account.id]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    status: "error",
                    message: "Account not found."
                });
            }

            res.json({
                status: "success",
                data: result.rows[0]
            });

        } catch (error) {
            console.error("Account retrieval error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve account."
            });
        }
    }
);

// =====================================
// USER PERSONAL DASHBOARD
// =====================================

app.get(
    "/api/me",
    authenticateToken,
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    u.id,
                    u.rfid_uid,
                    u.full_name,
                    u.total_points,
                    u.created_at,

                    COUNT(t.id) FILTER (
                        WHERE t.material_type = 'Metal'
                    ) AS metal_count,

                    COUNT(t.id) FILTER (
                        WHERE t.material_type = 'Plastic'
                    ) AS plastic_count,

                    COUNT(t.id) AS transaction_count

                 FROM users u

                 LEFT JOIN transactions t
                    ON t.user_id = u.id

                 WHERE u.account_id = $1
                 AND u.is_deleted = FALSE

                 GROUP BY u.id`,
                [req.account.id]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    status: "error",
                    message: "User recycling profile not found."
                });
            }

            res.json({
                status: "success",
                data: result.rows[0]
            });

        } catch (error) {
            console.error("User dashboard error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve your dashboard."
            });
        }
    }
);

// =====================================
// USER PERSONAL TRANSACTIONS
// =====================================

app.get(
    "/api/me/transactions",
    authenticateToken,
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    t.id,
                    u.rfid_uid,
                    t.material_type,
                    t.points_earned,
                    t.created_at

                 FROM transactions t

                 INNER JOIN users u
                    ON t.user_id = u.id

                 WHERE u.account_id = $1
                 AND u.is_deleted = FALSE

                 ORDER BY t.created_at DESC`,
                [req.account.id]
            );

            res.json({
                status: "success",
                count: result.rows.length,
                data: result.rows
            });

        } catch (error) {
            console.error("User transactions error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve your transactions."
            });
        }
    }
);

// =====================================
// USER - DELETE MY ACCOUNT
// PASSWORD VERIFICATION + SOFT DELETE
// =====================================

app.delete(
    "/api/me/account",
    authenticateToken,
    async (req, res) => {
        let client;
        let transactionStarted = false;

        try {
            if (req.account.role !== "user") {
                return res.status(403).json({
                    status: "error",
                    message: "Only user accounts can use this feature."
                });
            }

            const { password } = req.body;

            if (
                typeof password !== "string" ||
                !password.trim()
            ) {
                return res.status(400).json({
                    status: "error",
                    message: "Your current password is required."
                });
            }

            client = await pool.connect();

            await client.query("BEGIN");
            transactionStarted = true;

            const accountResult = await client.query(
                `SELECT
                    id,
                    password_hash

                 FROM accounts

                 WHERE id = $1
                 AND is_deleted = FALSE
                 AND role = 'user'

                 FOR UPDATE`,
                [req.account.id]
            );

            if (accountResult.rows.length === 0) {
                await client.query("ROLLBACK");
                transactionStarted = false;

                return res.status(404).json({
                    status: "error",
                    message: "Account not found or already deleted."
                });
            }

            const account = accountResult.rows[0];

            const passwordMatch = await bcrypt.compare(
                password,
                account.password_hash
            );

            if (!passwordMatch) {
                await client.query("ROLLBACK");
                transactionStarted = false;

                return res.status(400).json({
                    status: "error",
                    message: "Incorrect password. Your account was not deleted."
                });
            }

            await client.query(
                `UPDATE users
                 SET is_deleted = TRUE,
                     deleted_at = NOW()
                 WHERE account_id = $1
                 AND is_deleted = FALSE`,
                [req.account.id]
            );

            await client.query(
                `UPDATE accounts
                 SET is_deleted = TRUE,
                     deleted_at = NOW()
                 WHERE id = $1
                 AND is_deleted = FALSE`,
                [req.account.id]
            );

            await client.query("COMMIT");
            transactionStarted = false;

            res.json({
                status: "success",
                message: "Your account has been deactivated successfully. Your recycling transaction history was preserved."
            });

        } catch (error) {
            if (client && transactionStarted) {
                try {
                    await client.query("ROLLBACK");
                } catch (rollbackError) {
                    console.error(
                        "Delete account rollback error:",
                        rollbackError.message
                    );
                }
            }

            console.error("Delete account error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to delete your account."
            });

        } finally {
            if (client) client.release();
        }
    }
);

// =====================================
// ADMIN DASHBOARD
// =====================================

app.get(
    "/api/dashboard",
    authenticateToken,
    requireAdmin,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    (SELECT COALESCE(SUM(total_points), 0)
                     FROM users
                     WHERE is_deleted = FALSE) AS total_points,

                    (SELECT COUNT(*)
                     FROM transactions t
                     INNER JOIN users u ON u.id = t.user_id
                     WHERE t.material_type = 'Metal'
                     AND u.is_deleted = FALSE) AS metal_count,

                    (SELECT COUNT(*)
                     FROM transactions t
                     INNER JOIN users u ON u.id = t.user_id
                     WHERE t.material_type = 'Plastic'
                     AND u.is_deleted = FALSE) AS plastic_count,

                    (SELECT COUNT(*)
                     FROM users
                     WHERE is_deleted = FALSE) AS user_count
            `);

            res.json({
                status: "success",
                data: result.rows[0]
            });

        } catch (error) {
            console.error("Admin dashboard error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve dashboard statistics."
            });
        }
    }
);

// =====================================
// ADMIN - GET ALL ACTIVE USERS
// =====================================

app.get(
    "/api/users",
    authenticateToken,
    requireAdmin,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    u.id,
                    u.rfid_uid,
                    u.full_name,
                    u.total_points,
                    u.created_at,
                    a.username,

                    COUNT(t.id) FILTER (
                        WHERE t.material_type = 'Metal'
                    ) AS metal_count,

                    COUNT(t.id) FILTER (
                        WHERE t.material_type = 'Plastic'
                    ) AS plastic_count,

                    COUNT(t.id) AS transaction_count

                FROM users u

                LEFT JOIN accounts a
                    ON a.id = u.account_id

                LEFT JOIN transactions t
                    ON t.user_id = u.id

                WHERE u.is_deleted = FALSE

                GROUP BY u.id, a.username

                ORDER BY u.id DESC
            `);

            res.json({
                status: "success",
                count: result.rows.length,
                data: result.rows
            });

        } catch (error) {
            console.error("Admin users error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve users."
            });
        }
    }
);

// =====================================
// ADMIN - GET ONE ACTIVE USER
// =====================================

app.get(
    "/api/users/:id",
    authenticateToken,
    requireAdmin,
    async (req, res) => {
        try {
            const { id } = req.params;

            if (!/^\d+$/.test(id)) {
                return res.status(400).json({
                    status: "error",
                    message: "Invalid user ID."
                });
            }

            const result = await pool.query(
                `SELECT
                    u.*,
                    a.username

                 FROM users u

                 LEFT JOIN accounts a
                    ON a.id = u.account_id

                 WHERE u.id = $1
                 AND u.is_deleted = FALSE`,
                [id]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    status: "error",
                    message: "User not found."
                });
            }

            res.json({
                status: "success",
                data: result.rows[0]
            });

        } catch (error) {
            console.error("User details error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve user."
            });
        }
    }
);

// =====================================
// ADMIN - REGISTER RFID USER
// =====================================

app.post(
    "/api/users",
    authenticateToken,
    requireAdmin,
    async (req, res) => {
        try {
            const { rfid_uid, full_name } = req.body;

            if (!rfid_uid || !full_name) {
                return res.status(400).json({
                    status: "error",
                    message: "RFID UID and full name are required."
                });
            }

            const cleanUID = String(rfid_uid)
                .replace(/\s+/g, "")
                .toUpperCase();

            const cleanName = String(full_name).trim();

            if (!cleanUID || cleanUID.length > 50) {
                return res.status(400).json({
                    status: "error",
                    message: "Please enter a valid RFID UID."
                });
            }

            if (cleanName.length < 2 || cleanName.length > 100) {
                return res.status(400).json({
                    status: "error",
                    message: "Please enter a valid full name."
                });
            }

            const result = await pool.query(
                `INSERT INTO users
                    (rfid_uid, full_name)
                 VALUES ($1, $2)
                 RETURNING *`,
                [cleanUID, cleanName]
            );

            res.status(201).json({
                status: "success",
                message: "User registered successfully!",
                data: result.rows[0]
            });

        } catch (error) {
            if (error.code === "23505") {
                return res.status(409).json({
                    status: "error",
                    message: "This RFID UID is already registered."
                });
            }

            console.error("RFID registration error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to register user."
            });
        }
    }
);

// =====================================
// ADMIN - DELETE USER
// SOFT DELETE
// =====================================

app.delete(
    "/api/users/:id",
    authenticateToken,
    requireAdmin,
    async (req, res) => {
        let client;
        let transactionStarted = false;

        try {
            const { id } = req.params;

            if (!/^\d+$/.test(id)) {
                return res.status(400).json({
                    status: "error",
                    message: "Invalid user ID."
                });
            }

            client = await pool.connect();

            await client.query("BEGIN");
            transactionStarted = true;

            const result = await client.query(
                `SELECT
                    u.id,
                    u.account_id,
                    a.role

                 FROM users u

                 LEFT JOIN accounts a
                    ON a.id = u.account_id

                 WHERE u.id = $1
                 AND u.is_deleted = FALSE

                 FOR UPDATE OF u`,
                [id]
            );

            if (result.rows.length === 0) {
                await client.query("ROLLBACK");
                transactionStarted = false;

                return res.status(404).json({
                    status: "error",
                    message: "User not found or already deleted."
                });
            }

            const user = result.rows[0];

            if (user.role === "admin") {
                await client.query("ROLLBACK");
                transactionStarted = false;

                return res.status(403).json({
                    status: "error",
                    message: "Admin accounts cannot be deleted here."
                });
            }

            await client.query(
                `UPDATE users
                 SET is_deleted = TRUE,
                     deleted_at = NOW()
                 WHERE id = $1`,
                [id]
            );

            if (user.account_id) {
                await client.query(
                    `UPDATE accounts
                     SET is_deleted = TRUE,
                         deleted_at = NOW()
                     WHERE id = $1
                     AND role = 'user'`,
                    [user.account_id]
                );
            }

            await client.query("COMMIT");
            transactionStarted = false;

            res.json({
                status: "success",
                message: "User deleted successfully. Transaction history was preserved."
            });

        } catch (error) {
            if (client && transactionStarted) {
                try {
                    await client.query("ROLLBACK");
                } catch (rollbackError) {
                    console.error(
                        "Delete user rollback error:",
                        rollbackError.message
                    );
                }
            }

            console.error("Delete user error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to delete user."
            });

        } finally {
            if (client) client.release();
        }
    }
);

// =====================================
// ADMIN - ALL TRANSACTIONS
// =====================================

app.get(
    "/api/transactions",
    authenticateToken,
    requireAdmin,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    t.id,
                    t.user_id,
                    u.rfid_uid,
                    u.full_name,
                    t.material_type,
                    t.points_earned,
                    t.created_at

                FROM transactions t

                INNER JOIN users u
                    ON t.user_id = u.id

                ORDER BY t.created_at DESC
            `);

            res.json({
                status: "success",
                count: result.rows.length,
                data: result.rows
            });

        } catch (error) {
            console.error("Admin transactions error:", error.message);

            res.status(500).json({
                status: "error",
                message: "Unable to retrieve transactions."
            });
        }
    }
);

// =====================================
// ESP8266 - SAVE RECYCLING TRANSACTION
// =====================================

app.post("/api/transactions", async (req, res) => {
    let client;
    let transactionStarted = false;

    try {
        const { rfid_uid, material_type } = req.body;

        if (!rfid_uid || !material_type) {
            return res.status(400).json({
                status: "error",
                message: "RFID UID and material type are required."
            });
        }

        const cleanUID = String(rfid_uid)
            .replace(/\s+/g, "")
            .toUpperCase();

        const material = String(material_type)
            .trim()
            .toLowerCase();

        if (material !== "metal" && material !== "plastic") {
            return res.status(400).json({
                status: "error",
                message: "Material must be Metal or Plastic."
            });
        }

        const formattedMaterial =
            material.charAt(0).toUpperCase() + material.slice(1);

        const points = material === "metal" ? 10 : 5;

        client = await pool.connect();

        await client.query("BEGIN");
        transactionStarted = true;

        const userResult = await client.query(
            `SELECT
                id,
                rfid_uid,
                full_name

             FROM users

             WHERE rfid_uid = $1
             AND is_deleted = FALSE

             FOR UPDATE`,
            [cleanUID]
        );

        if (userResult.rows.length === 0) {
            await client.query("ROLLBACK");
            transactionStarted = false;

            return res.status(404).json({
                status: "error",
                message: "RFID UID is not registered or its profile is inactive."
            });
        }

        const user = userResult.rows[0];

        const transactionResult = await client.query(
            `INSERT INTO transactions
                (user_id, material_type, points_earned)
             VALUES ($1, $2, $3)
             RETURNING *`,
            [user.id, formattedMaterial, points]
        );

        const updatedUser = await client.query(
            `UPDATE users
             SET total_points = total_points + $1
             WHERE id = $2
             AND is_deleted = FALSE
             RETURNING total_points`,
            [points, user.id]
        );

        if (updatedUser.rows.length === 0) {
            throw new Error("User profile is no longer active.");
        }

        await client.query("COMMIT");
        transactionStarted = false;

        res.status(201).json({
            status: "success",
            message: "Recycling transaction saved successfully!",
            data: {
                transaction: transactionResult.rows[0],
                user: {
                    rfid_uid: user.rfid_uid,
                    full_name: user.full_name,
                    total_points: updatedUser.rows[0].total_points
                }
            }
        });

    } catch (error) {
        if (client && transactionStarted) {
            try {
                await client.query("ROLLBACK");
            } catch (rollbackError) {
                console.error(
                    "Transaction rollback error:",
                    rollbackError.message
                );
            }
        }

        console.error("Transaction error:", error.message);

        res.status(500).json({
            status: "error",
            message: "Unable to save recycling transaction."
        });

    } finally {
        if (client) client.release();
    }
});

// =====================================
// START SERVER
// =====================================

app.listen(PORT, () => {
    console.log("--------------------------------");
    console.log("ECOPOINT BACKEND");
    console.log(`Server running at http://localhost:${PORT}`);
    console.log("--------------------------------");
});
