const express = require("express");
const mongoose = require("mongoose");
const dotenv = require("dotenv");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

dotenv.config();

const app = express();
app.use(express.json());
app.use(cors());

/* ==============================
   MongoDB Connection
============================== */
mongoose.connect("mongodb+srv://vanshrajv72_db_user:<vansh@4321>@vansh-db-users.hwgxwks.mongodb.net/?appName=vansh-db-users")
.then(() => console.log("MongoDB Connected"))
.catch(err => console.log(err));

/* ==============================
   User Model
============================== */
const userSchema = new mongoose.Schema({
    name: String,
    email: { type: String, unique: true },
    password: String
}, { timestamps: true });

const User = mongoose.model("User", userSchema);

/* ==============================
   JWT Middleware
============================== */
const protect = (req, res, next) => {
    let token = req.headers.authorization;

    if (token && token.startsWith("Bearer")) {
        try {
            token = token.split(" ")[1];
            const decoded = jwt.verify(token, "mysecretkey");
            req.user = decoded;
            next();
        } catch (error) {
            res.status(401).json({ message: "Invalid Token" });
        }
    } else {
        res.status(401).json({ message: "No Token" });
    }
};

/* ==============================
   Generate Token
============================== */
const generateToken = (id) => {
    return jwt.sign({ id }, "mysecretkey", {
        expiresIn: "30d"
    });
};

/* ==============================
   Routes
============================== */

// Register
app.post("/api/auth/register", async (req, res) => {
    const { name, email, password } = req.body;

    try {
        const userExists = await User.findOne({ email });

        if (userExists) {
            return res.status(400).json({ message: "User already exists" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const user = await User.create({
            name,
            email,
            password: hashedPassword
        });

        res.status(201).json({
            _id: user._id,
            name: user.name,
            email: user.email,
            token: generateToken(user._id)
        });

    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Login
app.post("/api/auth/login", async (req, res) => {
    const { email, password } = req.body;

    try {
        const user = await User.findOne({ email });

        if (user && await bcrypt.compare(password, user.password)) {
            res.json({
                _id: user._id,
                name: user.name,
                email: user.email,
                token: generateToken(user._id)
            });
        } else {
            res.status(401).json({ message: "Invalid credentials" });
        }

    } catch (error) {
        res.status(500).json({ message: error.message });
    }
});

// Protected Route
app.get("/api/users/profile", protect, (req, res) => {
    res.json({
        message: "Profile Accessed",
        user: req.user
    });
});

/* ==============================
   Server Start
============================== */
const PORT = 5000;

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});