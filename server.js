const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const winston = require("winston");
const fetch = require("node-fetch");
const { createObjectCsvWriter } = require("csv-writer");
const rateLimit = require("express-rate-limit");
const http = require("http");
const { Server } = require("socket.io");
const app = express();
const server = http.createServer(app);
const io = new Server(server);
app.use(express.json());

// Logger
const logger = winston.createLogger({
  level: "info",
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [new winston.transports.File({ filename: "actions.log" })],
});

// Database
const db = new sqlite3.Database("imei.db");
db.serialize(() => {
  db.run(
    `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT DEFAULT 'user')`
  );
  db.run(
    `CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, user_id INTEGER, imei TEXT, status TEXT, details TEXT, latitude REAL, longitude REAL, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)`
  );
  db.run(
    `CREATE TABLE IF NOT EXISTS admin_config (key TEXT PRIMARY KEY, value TEXT)`
  );
  // Initialize admin password if not set
  db.get(
    "SELECT value FROM admin_config WHERE key = ?",
    ["admin_password"],
    (err, row) => {
      if (!row) {
        bcrypt.hash("supersecretadmin123", 10, (err, hash) => {
          db.run("INSERT INTO admin_config (key, value) VALUES (?, ?)", [
            "admin_password",
            hash,
          ]);
          logger.info("Default admin password initialized");
        });
      }
    }
  );
});

// JWT Secret and Admin Password
const JWT_SECRET = process.env.JWT_SECRET || "your-secret-key";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "supersecretadmin123"; // Use env variable in production

// Rate limiting
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 100 });
app.use(limiter);

// Socket.io connection
io.on("connection", (socket) => {
  logger.info(`User connected: ${socket.id}`);
  socket.on("disconnect", () => {
    logger.info(`User disconnected: ${socket.id}`);
  });
});

// Input sanitization
function sanitizeInput(input) {
  return input.replace(/[<>"'&]/g, "");
}

// Register
app.post("/register", async (req, res) => {
  const { username, password, role = "user", adminPassword } = req.body;
  const sanitizedUsername = sanitizeInput(username);
  if (!sanitizedUsername || !password)
    return res.status(400).json({ error: "Username and password required" });
  if (role === "admin") {
    db.get(
      "SELECT value FROM admin_config WHERE key = ?",
      ["admin_password"],
      async (err, row) => {
        if (err || !row || !(await bcrypt.compare(adminPassword, row.value))) {
          logger.warn(
            `Unauthorized admin registration attempt: ${sanitizedUsername}`
          );
          return res.status(403).json({ error: "Invalid admin password" });
        }
        const hashed = await bcrypt.hash(password, 10);
        db.run(
          "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
          [sanitizedUsername, hashed, role],
          (err) => {
            if (err) {
              logger.error(
                `Registration error for ${sanitizedUsername}: ${err.message}`
              );
              return res
                .status(500)
                .json({ error: "User already exists or database error" });
            }
            logger.info(`User registered: ${sanitizedUsername}, Role: ${role}`);
            io.emit("notification", {
              message: `New user registered: ${sanitizedUsername}`,
            });
            res.json({ message: "Registered successfully" });
          }
        );
      }
    );
  } else {
    const hashed = await bcrypt.hash(password, 10);
    db.run(
      "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
      [sanitizedUsername, hashed, "user"],
      (err) => {
        if (err) {
          logger.error(
            `Registration error for ${sanitizedUsername}: ${err.message}`
          );
          return res
            .status(500)
            .json({ error: "User already exists or database error" });
        }
        logger.info(`User registered: ${sanitizedUsername}, Role: user`);
        io.emit("notification", {
          message: `New user registered: ${sanitizedUsername}`,
        });
        res.json({ message: "Registered successfully" });
      }
    );
  }
});

// Login
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const sanitizedUsername = sanitizeInput(username);
  if (!sanitizedUsername || !password)
    return res.status(400).json({ error: "Username and password required" });
  db.get(
    "SELECT * FROM users WHERE username = ?",
    [sanitizedUsername],
    async (err, user) => {
      if (err || !user || !(await bcrypt.compare(password, user.password))) {
        logger.warn(`Failed login attempt for ${sanitizedUsername}`);
        return res.status(401).json({ error: "Invalid credentials" });
      }
      const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, {
        expiresIn: "1h",
      });
      logger.info(`User logged in: ${sanitizedUsername}, Role: ${user.role}`);
      io.emit("notification", {
        message: `User logged in: ${sanitizedUsername}`,
      });
      res.json({ token, role: user.role });
    }
  );
});

// Auth middleware
const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token)
    return res.status(401).json({ error: "Unauthorized: No token provided" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    logger.error(`Invalid token: ${e.message}`);
    res.status(401).json({ error: "Invalid or expired token" });
  }
};

// Admin password middleware for sensitive routes
const adminPasswordMiddleware = async (req, res, next) => {
  if (req.user.role !== "admin")
    return res.status(403).json({ error: "Admin access only" });
  const { adminPassword } = req.body;
  db.get(
    "SELECT value FROM admin_config WHERE key = ?",
    ["admin_password"],
    async (err, row) => {
      if (err || !row || !(await bcrypt.compare(adminPassword, row.value))) {
        logger.warn(`Invalid admin password attempt by user ${req.user.id}`);
        return res.status(403).json({ error: "Invalid admin password" });
      }
      next();
    }
  );
};

// Luhn algorithm for IMEI validation
function validateIMEI(imei) {
  if (!/^\d{15}$/.test(imei)) return false;
  let sum = 0;
  for (let i = 0; i < imei.length; i++) {
    let digit = parseInt(imei[i]);
    if (i % 2 === 1) {
      let doubled = digit * 2;
      sum += doubled > 9 ? doubled - 9 : doubled;
    } else {
      sum += digit;
    }
  }
  return sum % 10 === 0;
}

// Check IMEI with location (mock or real API)
app.post("/check-imei", authMiddleware, async (req, res) => {
  const { imei } = req.body;
  const sanitizedIMEI = sanitizeInput(imei);
  if (!sanitizedIMEI) return res.status(400).json({ error: "IMEI required" });
  if (!validateIMEI(sanitizedIMEI)) {
    logger.warn(
      `Invalid IMEI attempt by user ${req.user.id}: ${sanitizedIMEI}`
    );
    return res
      .status(400)
      .json({ error: "Invalid IMEI format or check digit" });
  }
  // Mock location data (replace with real location API, e.g., Mappls)
  const location = {
    latitude: 51.505 + Math.random() * 0.1,
    longitude: -0.09 + Math.random() * 0.1,
  };
  try {
    // Replace with real IMEI API call
    const apiResponse = await fetch(
      `https://api.imei.info/check?imei=${sanitizedIMEI}&key=YOUR_IMEI_API_KEY`
    );
    const data = await apiResponse.json();
    const details = JSON.stringify(data) || "No details available";
    db.run(
      "INSERT INTO history (user_id, imei, status, details, latitude, longitude) VALUES (?, ?, ?, ?, ?, ?)",
      [
        req.user.id,
        sanitizedIMEI,
        "valid",
        details,
        location.latitude,
        location.longitude,
      ],
      (err) => {
        if (err) {
          logger.error(
            `DB insert error for IMEI ${sanitizedIMEI}: ${err.message}`
          );
          return res.status(500).json({ error: "Database error" });
        }
        logger.info(
          `IMEI checked by user ${req.user.id}: ${sanitizedIMEI}, Location: ${location.latitude},${location.longitude}`
        );
        io.emit("notification", {
          message: `IMEI checked: ${sanitizedIMEI}`,
          userId: req.user.id,
        });
        res.json({ status: "valid", details, location });
      }
    );
  } catch (e) {
    logger.error(`API error for IMEI ${sanitizedIMEI}: ${e.message}`);
    res.status(500).json({ error: "API error fetching device details" });
  }
});

// Get User History
app.get("/history", authMiddleware, (req, res) => {
  db.all(
    "SELECT * FROM history WHERE user_id = ? ORDER BY timestamp DESC",
    [req.user.id],
    (err, rows) => {
      if (err) {
        logger.error(`DB fetch error for user ${req.user.id}: ${err.message}`);
        return res.status(500).json({ error: "Database error" });
      }
      res.json(rows);
    }
  );
});

// Export History as CSV
app.get("/export-history", authMiddleware, async (req, res) => {
  const csvPath = `history-${req.user.id}.csv`;
  const csvWriter = createObjectCsvWriter({
    path: csvPath,
    header: [
      { id: "imei", title: "IMEI" },
      { id: "status", title: "Status" },
      { id: "details", title: "Details" },
      { id: "latitude", title: "Latitude" },
      { id: "longitude", title: "Longitude" },
      { id: "timestamp", title: "Timestamp" },
    ],
  });
  db.all(
    "SELECT * FROM history WHERE user_id = ?",
    [req.user.id],
    async (err, rows) => {
      if (err) {
        logger.error(`DB fetch for export error: ${err.message}`);
        return res.status(500).json({ error: "Database error" });
      }
      await csvWriter.writeRecords(rows);
      res.download(csvPath, () => {
        require("fs").unlinkSync(csvPath);
      });
    }
  );
});

// Admin: Get All Users
app.post(
  "/admin/users",
  authMiddleware,
  adminPasswordMiddleware,
  (req, res) => {
    db.all("SELECT id, username, role FROM users", (err, rows) => {
      if (err) {
        logger.error(`DB fetch error for admin users: ${err.message}`);
        return res.status(500).json({ error: "Database error" });
      }
      logger.info(`Admin ${req.user.id} viewed all users`);
      res.json(rows);
    });
  }
);

// Admin: Get All Logs
app.post("/admin/logs", authMiddleware, adminPasswordMiddleware, (req, res) => {
  db.all(
    "SELECT h.*, u.username FROM history h JOIN users u ON h.user_id = u.id ORDER BY h.timestamp DESC",
    (err, rows) => {
      if (err) {
        logger.error(`DB fetch error for admin logs: ${err.message}`);
        return res.status(500).json({ error: "Database error" });
      }
      logger.info(`Admin ${req.user.id} viewed all logs`);
      res.json(rows);
    }
  );
});

// Start server
server.listen(3000, () => {
  console.log("Server running on port 3000");
  logger.info("Server started");
});
