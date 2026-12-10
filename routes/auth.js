const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { requireJWT, requireRole } = require("../middleware/auth");

const router = express.Router();

// In-memory store (fine for an audit demo; use a DB in production)
const users = new Map();
// Seed admin (bcrypt hash of "Admin!2345")
users.set("admin", {
  username: "admin",
  hash: bcrypt.hashSync("Admin!2345", 10),
  role: "admin",
});

const usernames = new Set(["admin"]); // used only internally

// --- Weak-password rule fix: enforce strength ---
function passwordStrong(pw) {
  return (
    typeof pw === "string" &&
    pw.length >= 10 &&                                  // length, not just complexity
    /[a-z]/.test(pw) &&
    /[A-Z]/.test(pw) &&
    /[0-9]/.test(pw) &&
    /[^A-Za-z0-9]/.test(pw) &&
    !/^(password|qwerty|admin|letmein)/i.test(pw)        // block common prefixes
  );
}

router.post("/register", async (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password required" });
  }
  // FIX (privilege escalation): role must NOT come from the client
  const safeRole = "user";

  // FIX (enumeration): same generic message whether the user exists or not
  if (usernames.has(username)) {
    return res.status(400).json({ error: "Cannot create this account" });
  }
  if (!passwordStrong(password)) {
    return res.status(400).json({
      error:
        "Password must be 10+ chars with upper, lower, number, symbol, and no common words",
    });
  }
  const hash = await bcrypt.hash(password, 12);
  users.set(username, { username, hash, role: safeRole });
  usernames.add(username);
  res.status(201).json({ message: "Account created" });
});

router.post("/login", async (req, res) => {
  const { username, password } = req.body;
  const user = users.get(username);
  // FIX (enumeration): always bcrypt-compare and return one generic error,
  // with a constant-ish delay so timing cannot reveal valid usernames
  const hash = user
    ? user.hash
    : "$2b$12$C6UzMDM.H6dfI/f/IKcEe.O0000000000000000000000000000000";
  const ok = await bcrypt.compare(password || "", hash).catch(() => false);
  if (!user || !ok) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  // Session
  req.session.user = { username: user.username, role: user.role };
  // JWT
  const token = jwt.sign(
    { username: user.username, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "15m", algorithm: "HS256" }
  );
  res.json({
    token,
    // Token NOT stored in localStorage by the app; client keeps it in memory only.
    expiresIn: 900,
  });
});

router.post("/logout", (req, res) => {
  req.session.destroy(() => res.json({ message: "Logged out" }));
});

router.get("/me", (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: "Not authenticated" });
  res.json({ user: req.session.user });
});

// Admin-only endpoint, protected by BOTH session and role
router.get("/admin/users", (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: "Not authenticated" });
  if (req.session.user.role !== "admin") {
    return res.status(403).json({ error: "Forbidden" });
  }
  res.json({ users: [...usernames] });
});

// JWT version of the admin endpoint (for API clients)
router.get("/api2/admin/users", requireJWT, requireRole("admin"), (req, res) => {
  res.json({ users: [...usernames] });
});

module.exports = router;