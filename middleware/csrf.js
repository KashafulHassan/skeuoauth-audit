const crypto = require("crypto");

// Double-submit cookie + header pattern
function issueToken(req, res) {
  const token = crypto.randomBytes(24).toString("hex");
  res.cookie("csrf_token", token, { sameSite: "strict", httpOnly: false });
  res.json({ csrfToken: token });
}

function verifyToken(req, res, next) {
  if (req.method === "GET") return next();
  const cookie = req.cookies && req.cookies.csrf_token;
  const header = req.get("x-csrf-token");
  if (!cookie || !header || cookie !== header) {
    return res.status(403).json({ error: "Invalid CSRF token" });
  }
  next();
}

module.exports = { issueToken, verifyToken };