const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3').verbose();

// Ensure data directory exists
const dataDir = path.join(__dirname, '..', 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'contacts.db');
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
  db.run('PRAGMA journal_mode=WAL;');
  db.run('PRAGMA foreign_keys=ON;');
  db.run(`CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    ip TEXT,
    user_agent TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
});

const app = express();

// Security headers
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "'unsafe-inline'"],
      "style-src": ["'self'", "'unsafe-inline'"],
      "img-src": ["'self'", 'data:'],
      "connect-src": ["'self'"]
    }
  }
}));

// Basic CORS for same origin
app.use(cors({
  origin: (origin, cb) => cb(null, true),
  methods: ['GET', 'POST'],
}));

// Rate limiting to protect API
const limiter = rateLimit({ windowMs: 60 * 1000, max: 20 });
app.use('/api/', limiter);

// JSON parsing with small limit
app.use(express.json({ limit: '20kb' }));

// Serve static site from project root
app.use(express.static(path.join(__dirname, '..'))); // Serve a raiz do projeto, que agora contém os arquivos estáticos

// Email regex for simple validation
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

app.post('/api/contact', (req, res) => {
  const { name, email, phone = '', subject, message } = req.body || {};

  if (!name || !email || !subject || !message) {
    return res.status(400).json({ message: 'Campos obrigatórios ausentes.' });
  }
  if (typeof name !== 'string' || typeof email !== 'string' || typeof subject !== 'string' || typeof message !== 'string') {
    return res.status(400).json({ message: 'Formato inválido.' });
  }
  if (!emailRegex.test(email)) {
    return res.status(400).json({ message: 'E-mail inválido.' });
  }
  if (name.length > 200 || email.length > 200 || subject.length > 200 || message.length > 5000) {
    return res.status(400).json({ message: 'Dados muito longos.' });
  }

  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  const ua = req.headers['user-agent'] || '';

  const stmt = db.prepare('INSERT INTO contacts (name, email, phone, subject, message, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)');
  stmt.run(name.trim(), email.trim(), String(phone).trim(), subject.trim(), message.trim(), String(ip), String(ua), function(err) {
    if (err) {
      console.error('DB insert error', err);
      return res.status(500).json({ message: 'Erro interno.' });
    }
    return res.status(200).json({ message: 'OK', id: this.lastID });
  });
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});