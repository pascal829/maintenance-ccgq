const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');

const db = new sqlite3.Database('./maintenance.db');

db.serialize(() => {
  // Table des utilisateurs
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT DEFAULT 'technicien',
    createdAt TEXT DEFAULT CURRENT_TIMESTAMP
  )`);

  // Table des machines
  db.run(`CREATE TABLE IF NOT EXISTS machines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT,
    location TEXT,
    status TEXT DEFAULT 'opérationnel',
    lastMaintenance TEXT,
    nextMaintenance TEXT,
    incidents INTEGER DEFAULT 0,
    notes TEXT,
    technicienId INTEGER,
    FOREIGN KEY (technicienId) REFERENCES users(id)
  )`);

  // Table des interventions
  db.run(`CREATE TABLE IF NOT EXISTS interventions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    machineId INTEGER NOT NULL,
    date TEXT NOT NULL,
    type TEXT NOT NULL,
    technicien TEXT,
    duree REAL,
    description TEXT,
    resultat TEXT,
    FOREIGN KEY (machineId) REFERENCES machines(id) ON DELETE CASCADE
  )`);

  console.log('Base de données initialisée');
});

module.exports = db;