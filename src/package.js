require("dotenv").config();
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

// -------------------- In-Memory User Array --------------------
const users = []; // Example entry: { id: 1, username: "alice", passwordHash: "...", role: "admin" }

// -------------------- Config --------------------
const jwtSecret = process.env.JWT_SECRET || "dev_secret";
const jwtExpiresIn = process.env.JWT_EXPIRES_IN || "1h";
const saltRounds = parseInt(process.env.BCRYPT_SALT_ROUNDS || "12", 10);

// -------------------- Helpers --------------------
function createToken(user) {
  return jwt.sign(
    { userId: user.id, username: user.username, role: user.role },
    jwtSecret,
    { expiresIn: jwtExpiresIn }
  );
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  if (!authHeader) return res.status(401).json({ error: "Missing token" });

  const [scheme, token] = authHeader.split(" ");
  if (scheme !== "Bearer" || !token)
    return res.status(401).json({ error: "Invalid token format" });

  jwt.verify(token, jwtSecret, (err, decoded) => {
    if (err) return res.status(403).json({ error: "Invalid or expired token" });
    req.user = decoded;
    next();
  });
}

function authorizeRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Forbidden: insufficient role" });
    }
    next();
  };
}

// -------------------- Routes --------------------

// Register
app.post("/register", async (req, res) => {
  try {
    const { username, password, role } = req.body;
    if (!username || !password || !role) {
      return res
        .status(400)
        .json({ error: "username, password, and role required" });
    }

    const existing = users.find((u) => u.username === username);
    if (existing)
      return res.status(409).json({ error: "Username already exists" });

    const passwordHash = await bcrypt.hash(password, saltRounds);
    const user = { id: users.length + 1, username, passwordHash, role };
    users.push(user);

    const token = createToken(user);
    res.status(201).json({ message: "User registered", token });
  } catch (err) {
    res.status(500).json({ error: "Internal server error" });
  }
});

// Login
app.post("/login", async (req, res) => {
  const { username, password } = req.body;
  const user = users.find((u) => u.username === username);
  if (!user) return res.status(401).json({ error: "Invalid credentials" });

  const match = await bcrypt.compare(password, user.passwordHash);
  if (!match) return res.status(401).json({ error: "Invalid credentials" });

  const token = createToken(user);
  res.json({ message: "Login successful", token });
});

// Profile (any logged-in user)
app.get("/profile", authenticateToken, (req, res) => {
  const user = users.find((u) => u.id === req.user.userId);
  if (!user) return res.status(404).json({ error: "Unauthorized" });
  res.json({ id: user.id, username: user.username, role: user.role });
});

// Admin route
app.get("/admin", authenticateToken, authorizeRoles("admin"), (req, res) => {
  res.json({ message: "Welcome ${req.user.username}" });
});

// Manager route
app.get(
  "/manager",
  authenticateToken,
  authorizeRoles("admin", "manager"),
  (req, res) => {
    res.json({ message: "Welcome ${req.user.username}" });
  }
);

// User route
app.get(
  "/user",
  authenticateToken,
  authorizeRoles("admin", "manager", "user"),
  (req, res) => {
    res.json({ message: "Welcome ${req.user.username}" });
  }
);

// -------------------- Start Server --------------------
const port = process.env.PORT || 3000;
app.listen(port, () =>
  console.log(`Server running at http://localhost:${port}`)
);
