const express = require("express");
const cors = require("cors");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");
const path = require("path");

const app = express();

// ✅ Middlewares
app.use(cors());
app.use(bodyParser.json());

// ✅ Secret Key (Change this in production!)
const SECRET_KEY = "vitamin_secret_key";

// ✅ Initialize SQLite
const db = new sqlite3.Database("./db.sqlite3", (err) => {
  if (err) console.error("❌ Database connection error:", err);
  else console.log("✅ Connected to SQLite database.");
});

// ✅ Create users table if not exists
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    firstname TEXT,
    lastname TEXT,
    email TEXT UNIQUE,
    password TEXT
  )
`);

// 📝 Register Route
app.post("/register", (req, res) => {
  const { firstname, lastname, email, password } = req.body;

  if (!firstname || !lastname || !email || !password)
    return res.status(400).json({ message: "All fields are required" });

  const hashedPassword = bcrypt.hashSync(password, 10);

  const query = `INSERT INTO users (firstname, lastname, email, password) VALUES (?, ?, ?, ?)`;
  db.run(query, [firstname, lastname, email, hashedPassword], function (err) {
    if (err) {
      console.error("❌ Error inserting user:", err.message);
      if (err.message.includes("UNIQUE"))
        return res.status(400).json({ message: "User already exists" });
      return res.status(500).json({ message: "Database error" });
    }
    res.json({ message: "✅ User registered successfully!" });
  });
});

// 🔑 Login Route
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  db.get(`SELECT * FROM users WHERE email = ?`, [email], (err, user) => {
    if (err) {
      console.error("❌ Database error:", err.message);
      return res.status(500).json({ message: "Database error" });
    }
    if (!user) {
      return res.status(400).json({ message: "User not found" });
    }

    const isPasswordValid = bcrypt.compareSync(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ message: "Invalid password" });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      SECRET_KEY,
      { expiresIn: "1h" }
    );

    res.json({
      message: "✅ Login successful",
      token,
      firstname: user.firstname,
      email: user.email,
    });
  });
});

// 🧾 Protected Profile Route
app.get("/profile", (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(403).json({ message: "No token provided" });

  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) return res.status(401).json({ message: "Invalid token" });

    db.get(
      `SELECT firstname, lastname, email FROM users WHERE id = ?`,
      [decoded.id],
      (err, user) => {
        if (err || !user)
          return res.status(404).json({ message: "User not found" });
        res.json(user);
      }
    );
  });
});


// 🌐 Serve Frontend Build (React)
const buildPath = path.join(__dirname, "../frontend/build");
app.use(express.static(buildPath));

// For any unknown routes, serve the React app
app.get("*", (req, res) => {
  res.sendFile(path.join(buildPath, "index.html"));
});

// ✅ Start Server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
