
// =====================================
// ECOPOINT FRONTEND
// LOGIN, REGISTRATION, ADMIN & USER PORTAL
// =====================================

const API_URL = "http://localhost:3000/api";
const TOKEN_KEY = "ecopoint_token";

// =====================================
// GLOBAL VARIABLES
// =====================================

let currentAccount = null;
let allUsers = [];
let allTransactions = [];

// =====================================
// ELEMENTS
// =====================================

const authView = document.getElementById("authView");
const appView = document.getElementById("appView");

const loginSection = document.getElementById("loginSection");
const registerSection = document.getElementById("registerSection");

const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");

const loginMessage = document.getElementById("loginMessage");
const registerMessage = document.getElementById("registerMessage");

const loginButton = document.getElementById("loginButton");
const registerButton = document.getElementById("registerButton");

const logoutButton = document.getElementById("logoutButton");

const adminNavigation = document.getElementById("adminNavigation");
const userNavigation = document.getElementById("userNavigation");

const pageTitle = document.getElementById("pageTitle");
const pageSubtitle = document.getElementById("pageSubtitle");

// =====================================
// HELPER FUNCTIONS
// =====================================

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => {
        const entities = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        };

        return entities[character];
    });
}

function formatDate(date) {
    if (!date) return "—";

    const parsedDate = new Date(date);

    if (Number.isNaN(parsedDate.getTime())) {
        return "—";
    }

    return parsedDate.toLocaleString("en-PH", {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
    });
}

function getToken() {
    return sessionStorage.getItem(TOKEN_KEY);
}

function saveToken(token) {
    sessionStorage.setItem(TOKEN_KEY, token);
}

function clearToken() {
    sessionStorage.removeItem(TOKEN_KEY);
}

function showMessage(element, message, type = "") {
    if (!element) return;

    element.textContent = message;
    element.className = `form-message ${type}`;
}

function getData(result) {
    return result?.data ?? result;
}

// =====================================
// API REQUEST
// =====================================

async function fetchAPI(endpoint, options = {}) {
    const headers = {
        ...(options.headers || {})
    };

    if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
    }

    const token = getToken();

    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    const response = await fetch(`${API_URL}${endpoint}`, {
        ...options,
        headers
    });

    let result = {};

    try {
        result = await response.json();
    } catch {
        result = {};
    }

    if (!response.ok) {
        if (response.status === 401 || response.status === 403) {
            if (token) {
                clearToken();
            }
        }

        throw new Error(
            result.message || "Unable to connect to the server."
        );
    }

    return result;
}

// =====================================
// SWITCH LOGIN / REGISTRATION
// =====================================

document.getElementById("showRegisterButton")
    .addEventListener("click", () => {
        loginSection.hidden = true;
        registerSection.hidden = false;

        showMessage(loginMessage, "");
        showMessage(registerMessage, "");
    });

document.getElementById("showLoginButton")
    .addEventListener("click", () => {
        registerSection.hidden = true;
        loginSection.hidden = false;

        showMessage(loginMessage, "");
        showMessage(registerMessage, "");
    });

// =====================================
// LOGIN
// =====================================

loginForm.addEventListener("submit", async event => {
    event.preventDefault();

    const username = document
        .getElementById("loginUsername")
        .value.trim();

    const password = document
        .getElementById("loginPassword")
        .value;

    if (!username || !password) {
        showMessage(
            loginMessage,
            "Please enter your username and password.",
            "error"
        );
        return;
    }

    loginButton.disabled = true;
    loginButton.textContent = "Signing in...";

    showMessage(loginMessage, "");

    try {
        const result = await fetchAPI("/auth/login", {
            method: "POST",
            body: JSON.stringify({
                username,
                password
            })
        });

        if (!result.token) {
            throw new Error("The server did not return a login token.");
        }

        saveToken(result.token);

        loginForm.reset();

        await verifySession();

    } catch (error) {
        console.error("Login error:", error);

        clearToken();

        showMessage(loginMessage, error.message, "error");

    } finally {
        loginButton.disabled = false;
        loginButton.textContent = "Sign In";
    }
});

// =====================================
// USER REGISTRATION
// =====================================

registerForm.addEventListener("submit", async event => {
    event.preventDefault();

    const fullName = document
        .getElementById("registerFullName")
        .value.trim();

    const username = document
        .getElementById("registerUsername")
        .value.trim();

    const password = document
        .getElementById("registerPassword")
        .value;

    const confirmPassword = document
        .getElementById("confirmPassword")
        .value;

    if (!fullName || !username || !password || !confirmPassword) {
        showMessage(
            registerMessage,
            "Please complete all fields.",
            "error"
        );
        return;
    }

    if (password !== confirmPassword) {
        showMessage(
            registerMessage,
            "Passwords do not match.",
            "error"
        );
        return;
    }

    if (password.length < 8) {
        showMessage(
            registerMessage,
            "Password must have at least 8 characters.",
            "error"
        );
        return;
    }

    registerButton.disabled = true;
    registerButton.textContent = "Creating account...";

    showMessage(registerMessage, "");

    try {
        await fetchAPI("/auth/register", {
            method: "POST",
            body: JSON.stringify({
                full_name: fullName,
                username,
                password
            })
        });

        registerForm.reset();

        registerSection.hidden = true;
        loginSection.hidden = false;

        document.getElementById("loginUsername").value = username;

        showMessage(
            loginMessage,
            "Account created successfully! You can now sign in.",
            "success"
        );

    } catch (error) {
        console.error("Registration error:", error);

        showMessage(registerMessage, error.message, "error");

    } finally {
        registerButton.disabled = false;
        registerButton.textContent = "Create Account";
    }
});

// =====================================
// VERIFY LOGIN SESSION
// =====================================

async function verifySession() {
    try {
        const result = await fetchAPI("/auth/me");

        currentAccount = getData(result);

        if (currentAccount.account) {
            currentAccount = currentAccount.account;
        }

        if (!currentAccount || !currentAccount.role) {
            throw new Error("Unable to identify account role.");
        }

        if (
            currentAccount.role !== "admin" &&
            currentAccount.role !== "user"
        ) {
            throw new Error("Invalid account role.");
        }

        openApplication();

    } catch (error) {
        console.error("Session verification error:", error);

        clearToken();
        currentAccount = null;

        showLoginScreen();

        if (error.message) {
            showMessage(loginMessage, error.message, "error");
        }
    }
}

// =====================================
// SHOW AUTHENTICATION SCREEN
// =====================================

function showLoginScreen() {
    authView.hidden = false;
    appView.hidden = true;

    loginSection.hidden = false;
    registerSection.hidden = true;
}

// =====================================
// OPEN APPLICATION
// =====================================

async function openApplication() {
    authView.hidden = true;
    appView.hidden = false;

    document.getElementById("headerUserName").textContent =
        currentAccount.full_name || currentAccount.username;

    document.getElementById("headerUserRole").textContent =
        currentAccount.role === "admin" ? "Administrator" : "User";

    if (currentAccount.role === "admin") {
        adminNavigation.hidden = false;
        userNavigation.hidden = true;

        await showPage("admin-dashboard");

    } else {
        adminNavigation.hidden = true;
        userNavigation.hidden = false;

        await showPage("my-dashboard");
    }
}

// =====================================
// LOGOUT
// =====================================

function logoutAccount() {
    clearToken();

    currentAccount = null;
    allUsers = [];
    allTransactions = [];

    loginForm.reset();
    registerForm.reset();

    showMessage(loginMessage, "");
    showMessage(registerMessage, "");

    showLoginScreen();
}

logoutButton.addEventListener("click", () => {
    logoutAccount();
});

// =====================================
// NAVIGATION
// =====================================

const navLinks = document.querySelectorAll(".nav-link");
const pages = document.querySelectorAll(".page");

const pageInformation = {
    "admin-dashboard": {
        title: "Dashboard",
        subtitle: "Monitor ECOPOINT system activities."
    },
    "admin-users": {
        title: "Users",
        subtitle: "Manage registered ECOPOINT users."
    },
    "admin-transactions": {
        title: "Transactions",
        subtitle: "View all recycling transactions."
    },
    "my-dashboard": {
        title: "My Dashboard",
        subtitle: "Monitor your recycling points."
    },
    "my-transactions": {
        title: "My Transactions",
        subtitle: "View your personal recycling history."
    },
    "my-account": {
        title: "My Account",
        subtitle: "View your account information."
    }
};

async function showPage(targetPage) {
    const allowedPages = currentAccount?.role === "admin"
        ? ["admin-dashboard", "admin-users", "admin-transactions"]
        : ["my-dashboard", "my-transactions", "my-account"];

    if (!allowedPages.includes(targetPage)) {
        return;
    }

    pages.forEach(page => {
        page.classList.remove("active-page");
    });

    navLinks.forEach(link => {
        link.classList.remove("active");
    });

    const selectedPage = document.getElementById(targetPage);

    if (!selectedPage) return;

    selectedPage.classList.add("active-page");

    const selectedLink = document.querySelector(
        `.nav-link[data-page="${targetPage}"]`
    );

    if (selectedLink) {
        selectedLink.classList.add("active");
    }

    pageTitle.textContent = pageInformation[targetPage].title;
    pageSubtitle.textContent = pageInformation[targetPage].subtitle;

    window.location.hash = targetPage;

    try {
        switch (targetPage) {
            case "admin-dashboard":
                await loadAdminDashboard();
                break;

            case "admin-users":
                await loadUsers();
                break;

            case "admin-transactions":
                await loadAdminTransactions();
                break;

            case "my-dashboard":
                await loadUserDashboard();
                break;

            case "my-transactions":
                await loadUserTransactions();
                break;

            case "my-account":
                await loadUserAccount();
                break;
        }

    } catch (error) {
        console.error("Page loading error:", error);
    }
}

navLinks.forEach(link => {
    link.addEventListener("click", event => {
        event.preventDefault();

        showPage(link.dataset.page);
    });
});

// =====================================
// ADMIN DASHBOARD
// =====================================

async function loadAdminDashboard() {
    try {
        const result = await fetchAPI("/dashboard");
        const data = getData(result);

        document.getElementById("totalPoints").textContent =
            Number(data.total_points || 0).toLocaleString();

        document.getElementById("metalCount").textContent =
            Number(data.metal_count || 0).toLocaleString();

        document.getElementById("plasticCount").textContent =
            Number(data.plastic_count || 0).toLocaleString();

        document.getElementById("userCount").textContent =
            Number(data.user_count || 0).toLocaleString();

    } catch (error) {
        console.error("Admin dashboard error:", error);
    }
}

// =====================================
// ADMIN USERS
// =====================================

async function loadUsers() {
    const table = document.getElementById("usersTable");

    try {
        const result = await fetchAPI("/users");

        allUsers = getData(result) || [];

        displayUsers(allUsers);

    } catch (error) {
        console.error("Users error:", error);

        table.innerHTML = `
            <tr>
                <td colspan="7">Unable to load users.</td>
            </tr>
        `;
    }
}

function displayUsers(users) {
    const table = document.getElementById("usersTable");

    if (!users.length) {
        table.innerHTML = `
            <tr>
                <td colspan="7">No users found.</td>
            </tr>
        `;
        return;
    }

    table.innerHTML = users.map(user => `
        <tr>
            <td>${escapeHTML(user.rfid_uid || "Not linked")}</td>
            <td>${escapeHTML(user.full_name || "—")}</td>
            <td>${escapeHTML(user.username || "—")}</td>
            <td>${Number(user.total_points || 0).toLocaleString()}</td>
            <td>${Number(user.metal_count || 0)}</td>
            <td>${Number(user.plastic_count || 0)}</td>
            <td>
                <button
                    type="button"
                    class="view-button"
                    data-user-id="${Number(user.id)}"
                >
                    View Details
                </button>

                <button
                    type="button"
                    class="delete-user-button"
                    data-delete-user-id="${Number(user.id)}"
                >
                    Delete
                </button>
            </td>
        </tr>
    `).join("");
}

// =====================================
// SEARCH USERS
// =====================================

const userSearch = document.getElementById("userSearch");

userSearch.addEventListener("input", () => {
    const searchValue = userSearch.value.toLowerCase().trim();

    const filteredUsers = allUsers.filter(user => {
        return (
            String(user.full_name || "").toLowerCase().includes(searchValue) ||
            String(user.rfid_uid || "").toLowerCase().includes(searchValue)
        );
    });

    displayUsers(filteredUsers);
});

// =====================================
// ADMIN REGISTER RFID USER
// =====================================

const addUserForm = document.getElementById("addUserForm");
const addUserButton = document.getElementById("addUserButton");
const formMessage = document.getElementById("formMessage");

addUserForm.addEventListener("submit", async event => {
    event.preventDefault();

    const fullName = document.getElementById("fullName").value.trim();
    const rfidUID = document.getElementById("rfidUID").value.trim();

    if (!fullName || !rfidUID) {
        showMessage(formMessage, "Please complete all fields.", "error");
        return;
    }

    addUserButton.disabled = true;
    addUserButton.textContent = "Registering...";

    showMessage(formMessage, "");

    try {
        await fetchAPI("/users", {
            method: "POST",
            body: JSON.stringify({
                full_name: fullName,
                rfid_uid: rfidUID
            })
        });

        showMessage(
            formMessage,
            "User registered successfully!",
            "success"
        );

        addUserForm.reset();

        await loadUsers();
        await loadAdminDashboard();

    } catch (error) {
        console.error("Add user error:", error);

        showMessage(formMessage, error.message, "error");

    } finally {
        addUserButton.disabled = false;
        addUserButton.textContent = "+ Register User";
    }
});

// =====================================
// ADMIN DELETE USER
// =====================================

async function deleteUser(userId) {
    const user = allUsers.find(
        item => Number(item.id) === Number(userId)
    );

    if (!user) {
        alert("User information not found.");
        return;
    }

    const confirmed = confirm(
        `Are you sure you want to deactivate ${user.full_name}?\n\n` +
        "Their account will no longer be active, but their recycling transaction history will be preserved."
    );

    if (!confirmed) return;

    try {
        const result = await fetchAPI(`/users/${userId}`, {
            method: "DELETE"
        });

        alert(result.message || "User deleted successfully.");

        await loadUsers();
        await loadAdminDashboard();

    } catch (error) {
        console.error("Delete user error:", error);

        alert(error.message || "Unable to delete user.");
    }
}

// =====================================
// ADMIN USER DETAILS MODAL
// =====================================

const userModal = document.getElementById("userModal");
const userDetailsContent = document.getElementById("userDetailsContent");
const closeUserModal = document.getElementById("closeUserModal");

async function viewUserDetails(userId) {
    userModal.hidden = false;

    userDetailsContent.textContent = "Loading user details...";

    try {
        const result = await fetchAPI(`/users/${userId}`);
        const user = getData(result);

        const transactions = allTransactions.length
            ? allTransactions
            : getData(await fetchAPI("/transactions"));

        const userTransactions = transactions.filter(transaction => {
            return (
                Number(transaction.user_id) === Number(user.id) ||
                (
                    user.rfid_uid &&
                    transaction.rfid_uid === user.rfid_uid
                )
            );
        });

        userDetailsContent.innerHTML = `
            <div class="user-detail-grid">

                <div class="detail-item">
                    <span>Full Name</span>
                    <strong>${escapeHTML(user.full_name)}</strong>
                </div>

                <div class="detail-item">
                    <span>RFID UID</span>
                    <strong>${escapeHTML(user.rfid_uid || "Not linked")}</strong>
                </div>

                <div class="detail-item">
                    <span>Total Points</span>
                    <strong>${Number(user.total_points || 0).toLocaleString()}</strong>
                </div>

                <div class="detail-item">
                    <span>Registered Date</span>
                    <strong>${escapeHTML(formatDate(user.created_at))}</strong>
                </div>

            </div>

            <h3>Recycling History</h3>

            <div class="table-container">
                <table class="detail-transactions">
                    <thead>
                        <tr>
                            <th>Material</th>
                            <th>Points</th>
                            <th>Date</th>
                        </tr>
                    </thead>

                    <tbody>
                        ${
                            userTransactions.length === 0
                            ? `
                                <tr>
                                    <td colspan="3">No recycling records found.</td>
                                </tr>
                            `
                            : userTransactions.map(transaction => `
                                <tr>
                                    <td>${escapeHTML(transaction.material_type)}</td>
                                    <td>${Number(transaction.points_earned || 0)}</td>
                                    <td>${escapeHTML(formatDate(transaction.created_at))}</td>
                                </tr>
                            `).join("")
                        }
                    </tbody>
                </table>
            </div>
        `;

    } catch (error) {
        console.error("User details error:", error);

        userDetailsContent.textContent = error.message;
    }
}

// =====================================
// ADMIN TABLE BUTTON EVENTS
// =====================================

document.getElementById("usersTable").addEventListener("click", event => {

    const deleteButton = event.target.closest("[data-delete-user-id]");

    if (deleteButton) {
        deleteUser(deleteButton.dataset.deleteUserId);
        return;
    }

    const viewButton = event.target.closest("[data-user-id]");

    if (viewButton) {
        viewUserDetails(viewButton.dataset.userId);
    }
});

closeUserModal.addEventListener("click", () => {
    userModal.hidden = true;
});

userModal.addEventListener("click", event => {
    if (event.target === userModal) {
        userModal.hidden = true;
    }
});

document.addEventListener("keydown", event => {
    if (event.key === "Escape" && !userModal.hidden) {
        userModal.hidden = true;
    }
});

// =====================================
// ADMIN TRANSACTIONS
// =====================================

async function loadAdminTransactions() {
    const table = document.getElementById("transactionTable");

    try {
        const result = await fetchAPI("/transactions");

        allTransactions = getData(result) || [];

        if (!allTransactions.length) {
            table.innerHTML = `
                <tr>
                    <td colspan="5">No transactions available.</td>
                </tr>
            `;
            return;
        }

        table.innerHTML = allTransactions.map(transaction => `
            <tr>
                <td>${escapeHTML(transaction.rfid_uid || "—")}</td>
                <td>${escapeHTML(transaction.full_name || "—")}</td>
                <td>${escapeHTML(transaction.material_type)}</td>
                <td>${Number(transaction.points_earned || 0)}</td>
                <td>${escapeHTML(formatDate(transaction.created_at))}</td>
            </tr>
        `).join("");

    } catch (error) {
        console.error("Admin transactions error:", error);

        table.innerHTML = `
            <tr>
                <td colspan="5">Unable to load transactions.</td>
            </tr>
        `;
    }
}

// =====================================
// USER DASHBOARD
// =====================================

async function loadUserDashboard() {
    try {
        const result = await fetchAPI("/me");
        const data = getData(result);

        document.getElementById("dashboardUserName").textContent =
            data.full_name || currentAccount.full_name || "User";

        document.getElementById("myTotalPoints").textContent =
            Number(data.total_points || 0).toLocaleString();

        document.getElementById("myMetalCount").textContent =
            Number(data.metal_count || 0).toLocaleString();

        document.getElementById("myPlasticCount").textContent =
            Number(data.plastic_count || 0).toLocaleString();

        document.getElementById("myTransactionCount").textContent =
            Number(data.transaction_count || 0).toLocaleString();

    } catch (error) {
        console.error("User dashboard error:", error);
    }
}

// =====================================
// USER TRANSACTIONS
// =====================================

async function loadUserTransactions() {
    const table = document.getElementById("myTransactionTable");

    try {
        const result = await fetchAPI("/me/transactions");
        const transactions = getData(result) || [];

        document.getElementById("myTransactionCount").textContent =
            transactions.length.toLocaleString();

        if (!transactions.length) {
            table.innerHTML = `
                <tr>
                    <td colspan="3">No transactions available.</td>
                </tr>
            `;
            return;
        }

        table.innerHTML = transactions.map(transaction => `
            <tr>
                <td>${escapeHTML(transaction.material_type)}</td>
                <td>${Number(transaction.points_earned || 0)}</td>
                <td>${escapeHTML(formatDate(transaction.created_at))}</td>
            </tr>
        `).join("");

    } catch (error) {
        console.error("User transactions error:", error);

        table.innerHTML = `
            <tr>
                <td colspan="3">Unable to load your transactions.</td>
            </tr>
        `;
    }
}

// =====================================
// USER ACCOUNT
// =====================================

async function loadUserAccount() {
    try {
        const result = await fetchAPI("/me");
        const data = getData(result);

        document.getElementById("accountFullName").textContent =
            data.full_name || currentAccount.full_name || "—";

        document.getElementById("accountUsername").textContent =
            currentAccount.username || "—";

        document.getElementById("accountRole").textContent =
            currentAccount.role || "user";

        document.getElementById("accountRFID").textContent =
            data.rfid_uid || "Not linked";

    } catch (error) {
        console.error("User account error:", error);
    }
}

// =====================================
// USER DELETE OWN ACCOUNT
// =====================================

const deleteAccountButton = document.getElementById("deleteAccountButton");
const deleteAccountMessage = document.getElementById("deleteAccountMessage");

deleteAccountButton.addEventListener("click", async () => {

    const confirmed = confirm(
        "Are you sure you want to deactivate your ECOPOINT account?\n\n" +
        "You will be logged out and will no longer be able to access your account. " +
        "Your recycling transaction history will be preserved."
    );

    if (!confirmed) return;

    const password = prompt(
        "For account verification, enter your current password:"
    );

    if (password === null) return;

    if (!password.trim()) {
        showMessage(
            deleteAccountMessage,
            "Password is required to delete your account.",
            "error"
        );
        return;
    }

    deleteAccountButton.disabled = true;
    deleteAccountButton.textContent = "Deleting account...";

    showMessage(deleteAccountMessage, "");

    try {
        const result = await fetchAPI("/me/account", {
            method: "DELETE",
            body: JSON.stringify({
                password
            })
        });

        alert(
            result.message ||
            "Your ECOPOINT account has been deactivated."
        );

        logoutAccount();

    } catch (error) {
        console.error("Delete account error:", error);

        showMessage(
            deleteAccountMessage,
            error.message || "Unable to delete your account.",
            "error"
        );

    } finally {
        deleteAccountButton.disabled = false;
        deleteAccountButton.textContent = "Delete My Account";
    }
});

// =====================================
// AUTOMATIC DATA REFRESH
// =====================================

setInterval(async () => {
    if (!currentAccount || !getToken()) return;

    const activePage = document.querySelector(".page.active-page");

    if (!activePage) return;

    try {
        switch (activePage.id) {
            case "admin-dashboard":
                await loadAdminDashboard();
                break;

            case "admin-users":
                await loadUsers();
                break;

            case "admin-transactions":
                await loadAdminTransactions();
                break;

            case "my-dashboard":
                await loadUserDashboard();
                break;

            case "my-transactions":
                await loadUserTransactions();
                break;
        }

    } catch (error) {
        console.error("Automatic refresh error:", error);
    }

}, 15000);

// =====================================
// START WEBSITE
// =====================================

async function startWebsite() {
    if (getToken()) {
        await verifySession();
    } else {
        showLoginScreen();
    }
}

startWebsite();

console.log("ECOPOINT Authentication System Loaded!");



// =====================================
// SHOW / HIDE PASSWORD
// =====================================

document.querySelectorAll("[data-toggle-password]").forEach(button => {

    button.addEventListener("click", () => {

        const passwordId = button.dataset.togglePassword;
        const passwordInput = document.getElementById(passwordId);

        if (!passwordInput) return;

        const isHidden = passwordInput.type === "password";

        passwordInput.type = isHidden ? "text" : "password";

        button.textContent = isHidden ? "Hide" : "Show";

        button.setAttribute(
            "aria-label",
            isHidden ? "Hide password" : "Show password"
        );

        button.setAttribute(
            "aria-pressed",
            isHidden ? "true" : "false"
        );

    });

});