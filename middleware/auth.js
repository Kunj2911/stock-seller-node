// middleware/auth.js
const jwt = require("jsonwebtoken");

function auth(req, res, next) {
  console.log("➡️", req.method, req.url);  // 👈 which route

  const header =
    req.headers.authorization ||
    req.headers.Authorization ||
    "";

  console.log("🔐 Auth header in middleware:", header);

  const token = header.startsWith("Bearer ")
    ? header.split(" ")[1]
    : null;

  console.log("🧾 Extracted token:", token ? token.slice(0, 30) + "..." : null);

  if (!token) {
    return res.status(401).json({ message: "No token provided" });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    console.log("✅ Decoded JWT payload:", decoded);

    req.userId = decoded.id;
    next();
  } catch (err) {
    console.error("JWT verify error:", err.message);
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

module.exports = auth;
