import "./styles.css";

const express = require("express");
const bcrypt = require("bcrypt");
const bodyParser = require("body-parser");

const app = express();
app.use(bodyParser.json());

// Fake in-memory user database (replace with real DB)
const users = [];

// Register user with hashed password
app.post("/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    // Generate salt & hash
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Store user
    users.push({ username, password: hashedPassword });
    res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Login user by verifying hash
app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    // Find user
    const user = users.find((u) => u.username === username);
    if (!user) {
      return res.status(400).json({ error: "User not found" });
    }

    // Compare password with hash
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    res.json({ message: "Login successful" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Run server
app.listen(3000, () => {
  console.log("Server running on http://localhost:3000");
});
