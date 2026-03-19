// server.js
require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors({
  origin: "*"
}));

// ================= CONFIG =================
const PORT = process.env.PORT || 5000;
const SECRET = process.env.SECRET || "mysecretkey";
const MONGO_URI = process.env.MONGO_URI;

// ================= DATABASE =================
mongoose.connect(MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected"))
  .catch(err => console.error("❌ DB Error:", err));

// ================= MODELS =================
const UserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  isAdmin: { type: Boolean, default: false }
});

const DataSchema = new mongoose.Schema({
  userId: { type: String, required: true },
  content: { type: String, required: true }
});

const User = mongoose.model("User", UserSchema);
const Data = mongoose.model("Data", DataSchema);

// ================= AUTH MIDDLEWARE =================
function auth(req, res, next) {
  const token = req.headers["authorization"];
  if (!token) return res.status(401).json({ message: "No token provided" });

  try {
    const decoded = jwt.verify(token, SECRET);
    req.userId = decoded.id;
    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid token" });
  }
}

// ================= ROUTES =================

// SIGNUP
app.post("/signup", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ message: "Email and password required" });

    const existing = await User.findOne({ email });
    if (existing)
      return res.status(400).json({ message: "User already exists" });

    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ email, password: hashed });

    await user.save();
    res.json({ message: "User created" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// LOGIN
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user)
      return res.status(400).json({ message: "User not found" });

    const match = await bcrypt.compare(password, user.password);
    if (!match)
      return res.status(400).json({ message: "Wrong password" });

    const token = jwt.sign({ id: user._id }, SECRET);
    res.json({ token, isAdmin: user.isAdmin });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// SAVE DATA
app.post("/save", auth, async (req, res) => {
  try {
    const { content } = req.body;

    if (!content)
      return res.status(400).json({ message: "Content required" });

    const data = new Data({ userId: req.userId, content });
    await data.save();

    res.json({ message: "Saved" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// GET MY DATA
app.get("/mydata", auth, async (req, res) => {
  try {
    const data = await Data.find({ userId: req.userId });
    res.json(data);
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// DELETE MY DATA
app.delete("/delete/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;

    const data = await Data.findOne({ _id: id, userId: req.userId });
    if (!data)
      return res.status(404).json({ message: "Not found" });

    await Data.deleteOne({ _id: id });

    res.json({ message: "Deleted successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// UPDATE MY DATA
app.put("/update/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;
    const { content } = req.body;

    if (!content)
      return res.status(400).json({ message: "Content required" });

    const data = await Data.findOne({ _id: id, userId: req.userId });
    if (!data)
      return res.status(404).json({ message: "Not found" });

    data.content = content;
    await data.save();

    res.json({ message: "Updated successfully" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// ADMIN: ALL USERS
app.get("/admin/users", auth, async (req, res) => {
  try {
    const user = await User.findById(req.userId);

    if (!user || !user.isAdmin)
      return res.status(403).json({ message: "Access denied" });

    const users = await User.find();
    res.json(users);
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// ADMIN: ALL DATA
app.get("/admin/data", auth, async (req, res) => {
  try {
    const user = await User.findById(req.userId);

    if (!user || !user.isAdmin)
      return res.status(403).json({ message: "Access denied" });

    const data = await Data.find();
    res.json(data);
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});
app.get("/", (req, res) => {
  res.send("🚀 Backend is running successfully");
});

// ================= START SERVER =================
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
