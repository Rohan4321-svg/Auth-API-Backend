require("dotenv").config();

const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const db = require("./db");

const app = express();
app.use(express.json());

/*
--------------------------------
Signup
--------------------------------
*/
app.post("/signup", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password || password.length < 8) {
    return res.status(400).json({ message: "Invalid input" });
  }

  const existing = db
    .prepare("SELECT id FROM users WHERE email = ?")
    .get(email);

  if (existing) {
    return res.status(409).json({ message: "Email already exists" });
  }

  const hash = await bcrypt.hash(password, 12);

  const result = db.prepare(
    "INSERT INTO users (email, password_hash) VALUES (?, ?)"
  ).run(email, hash);

  return res.status(201).json({ id: result.lastInsertRowid });
});

/*
--------------------------------
Login
--------------------------------
*/
app.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = db
    .prepare("SELECT * FROM users WHERE email = ?")
    .get(email);

  if (!user) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  const ok = await bcrypt.compare(password, user.password_hash);

  if (!ok) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign(
    { sub: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: "15m" }
  );

  res.json({ access_token: token });
});

/*
--------------------------------
Example protected endpoint
--------------------------------
*/
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.sendStatus(401);

  const [, token] = header.split(" ");

  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.user = payload;
    next();
  } catch {
    return res.sendStatus(401);
  }
}

app.get("/me", auth, (req, res) => {
  res.json(req.user);
});

app.listen(3000, () => {
  console.log("API running on http://localhost:3000");
});

