require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const auth = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).send("No token");

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(400).send("Invalid token");
  }
};

app.post('/register', async (req, res) => {
  const { email, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);
  await pool.query("INSERT INTO users(email,password) VALUES($1,$2)", [email, hashed]);
  res.send("User created");
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);

  if (!result.rows.length) return res.status(401).send("Invalid");

  const valid = await bcrypt.compare(password, result.rows[0].password);
  if (!valid) return res.status(401).send("Invalid");

  const token = jwt.sign({ email }, process.env.JWT_SECRET);
  res.json({ token });
});

app.get('/companies', auth, async (req, res) => {
  const result = await pool.query("SELECT * FROM companies ORDER BY id DESC");
  res.json(result.rows);
});

app.post('/companies', auth, async (req, res) => {
  const { name, industry } = req.body;
  const result = await pool.query(
    "INSERT INTO companies(name,industry) VALUES($1,$2) RETURNING *",
    [name, industry]
  );
  res.json(result.rows[0]);
});

app.listen(3000, () => console.log("Server running"));
