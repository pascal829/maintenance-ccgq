require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cron = require('node-cron');
const fetch = require('node-fetch');
const db = require('./database');

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET;
const ALERT_EMAIL = process.env.ALERT_EMAIL;
const ALERT_FROM = process.env.ALERT_FROM;

// Fonction générique d'envoi d'email via Brevo
async function sendEmail(to, toName, subject, htmlContent) {
  const response = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: {
      'accept': 'application/json',
      'api-key': process.env.BREVO_API_KEY,
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      sender: { email: ALERT_FROM, name: 'Maintenance CCGQ' },
      to: [{ email: to, name: toName }],
      subject,
      htmlContent
    })
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(JSON.stringify(error));
  }
  return response.json();
}

// Middleware pour vérifier qu'un utilisateur est connecté
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: 'Non authentifié' });

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token invalide' });
  }
}

// ===== ROUTES AUTHENTIFICATION =====

app.get('/api/auth/users', authMiddleware, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Accès réservé aux administrateurs' });
  }
  db.all('SELECT id, email, name, role, createdAt FROM users', [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json(rows);
  });
});

// Suppression d'un utilisateur (admin uniquement)
app.delete('/api/auth/users/:id', authMiddleware, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Accès réservé aux administrateurs' });
  }
  if (req.user.id === parseInt(req.params.id)) {
    return res.status(400).json({ error: 'Vous ne pouvez pas supprimer votre propre compte' });
  }
  db.run('DELETE FROM users WHERE id = ?', [req.params.id], function(err) {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json({ message: 'Utilisateur supprimé' });
  });
});

// Liste simplifiée pour tous les connectés (sélecteur technicien)
app.get('/api/users', authMiddleware, (req, res) => {
  db.all('SELECT id, name, role FROM users', [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json(rows);
  });
});

app.post('/api/auth/register', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Seul un administrateur peut créer des comptes' });
  }

  const { email, password, name, role } = req.body;
  if (!email || !password || !name) {
    return res.status(400).json({ error: 'Tous les champs sont requis' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    db.run(
      'INSERT INTO users (email, password, name, role) VALUES (?, ?, ?, ?)',
      [email, hashedPassword, name, role || 'technicien'],
      function(err) {
        if (err) {
          if (err.message.includes('UNIQUE')) {
            return res.status(400).json({ error: 'Cet email est déjà utilisé' });
          }
          return res.status(500).json({ error: 'Erreur serveur' });
        }
        res.json({ message: 'Compte créé avec succès', userId: this.lastID });
      }
    );
  } catch (err) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  db.get('SELECT * FROM users WHERE email = ?', [email], async (err, user) => {
    if (err || !user) {
      return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
    }
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
    }
    const token = jwt.sign(
      { id: user.id, email: user.email, name: user.name, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.json({
      token,
      user: { id: user.id, email: user.email, name: user.name, role: user.role }
    });
  });
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// ===== ROUTES MACHINES =====

app.get('/api/machines', authMiddleware, (req, res) => {
  db.all('SELECT * FROM machines', [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json(rows);
  });
});

app.post('/api/machines', authMiddleware, (req, res) => {
  const { name, type, location, status, lastMaintenance, nextMaintenance, notes, technicienId } = req.body;
  db.run(
    `INSERT INTO machines (name, type, location, status, lastMaintenance, nextMaintenance, incidents, notes, technicienId)
     VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
    [name, type, location, status, lastMaintenance, nextMaintenance, notes, technicienId || null],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ id: this.lastID, name, type, location, status, lastMaintenance, nextMaintenance, incidents: 0, notes, technicienId });
    }
  );
});

app.put('/api/machines/:id', authMiddleware, async (req, res) => {
  const { name, type, location, status, lastMaintenance, nextMaintenance, incidents, notes, technicienId } = req.body;

  db.get('SELECT * FROM machines WHERE id = ?', [req.params.id], async (err, oldMachine) => {
    if (!err && oldMachine && status === 'défaillant' && oldMachine.status !== 'défaillant') {
      const fullMachine = { ...oldMachine, name, type, location, status, nextMaintenance, technicienId };
      await sendFailureAlert(fullMachine);
    }
  });

  db.run(
    `UPDATE machines SET name=?, type=?, location=?, status=?, lastMaintenance=?, nextMaintenance=?, incidents=?, notes=?, technicienId=?
     WHERE id=?`,
    [name, type, location, status, lastMaintenance, nextMaintenance, incidents, notes, technicienId || null, req.params.id],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Machine mise à jour' });
    }
  );
});

app.delete('/api/machines/:id', authMiddleware, (req, res) => {
  db.run('DELETE FROM machines WHERE id=?', [req.params.id], function(err) {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json({ message: 'Machine supprimée' });
  });
});

// ===== ROUTES INTERVENTIONS =====

app.get('/api/interventions', authMiddleware, (req, res) => {
  db.all('SELECT * FROM interventions', [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json(rows);
  });
});

app.post('/api/interventions', authMiddleware, (req, res) => {
  const { machineId, date, type, technicien, duree, description, resultat } = req.body;
  db.run(
    `INSERT INTO interventions (machineId, date, type, technicien, duree, description, resultat)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [machineId, date, type, technicien, duree, description, resultat],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ id: this.lastID, machineId, date, type, technicien, duree, description, resultat });
    }
  );
});

// ===== SYSTÈME D'ALERTES EMAIL =====

function getEmailDestinataire(technicienId) {
  return new Promise((resolve) => {
    if (technicienId) {
      db.get('SELECT email, name FROM users WHERE id = ?', [technicienId], (err, user) => {
        resolve(user ? { email: user.email, name: user.name } : { email: ALERT_EMAIL, name: 'Équipe' });
      });
    } else {
      resolve({ email: ALERT_EMAIL, name: 'Équipe' });
    }
  });
}

async function sendMaintenanceAlert(machine, daysLeft) {
  const destinataire = await getEmailDestinataire(machine.technicienId);

  const subject = daysLeft === 0
    ? `🔴 Maintenance URGENTE aujourd'hui — ${machine.name}`
    : `⚠️ Maintenance dans ${daysLeft} jour(s) — ${machine.name}`;

  const htmlContent = `
    <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
      <div style="background-color: ${daysLeft <= 0 ? '#ef4444' : '#f59e0b'}; padding: 20px; border-radius: 8px 8px 0 0;">
        <h1 style="color: white; margin: 0; font-size: 20px;">
          ${daysLeft <= 0 ? '🔴 Maintenance urgente' : '⚠️ Rappel de maintenance'}
        </h1>
      </div>
      <div style="background: white; padding: 24px; border: 1px solid #e5e7eb; border-radius: 0 0 8px 8px;">
        <p style="font-size: 16px; color: #374151;">
          Bonjour ${destinataire.name},<br><br>
          ${daysLeft <= 0
            ? `La maintenance de <strong>${machine.name}</strong> est prévue <strong>aujourd'hui</strong>.`
            : `La maintenance de <strong>${machine.name}</strong> est prévue dans <strong>${daysLeft} jour(s)</strong>.`
          }
        </p>
        <table style="width: 100%; border-collapse: collapse; margin: 16px 0;">
          <tr style="background: #f9fafb;">
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Machine</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${machine.name}</td>
          </tr>
          <tr>
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Type</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${machine.type || '—'}</td>
          </tr>
          <tr style="background: #f9fafb;">
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Emplacement</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${machine.location || '—'}</td>
          </tr>
          <tr>
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Date prévue</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${new Date(machine.nextMaintenance).toLocaleDateString('fr-FR')}</td>
          </tr>
        </table>
        <p style="color: #6b7280; font-size: 14px;">
          Connectez-vous à l'application Maintenance CCGQ pour enregistrer l'intervention.
        </p>
      </div>
      <p style="text-align: center; color: #9ca3af; font-size: 12px; margin-top: 16px;">
        Maintenance CCGQ — Alerte automatique
      </p>
    </div>
  `;

  try {
    await sendEmail(destinataire.email, destinataire.name, subject, htmlContent);
    console.log(`✅ Email envoyé à ${destinataire.email} pour ${machine.name} (${daysLeft} jours)`);
  } catch (err) {
    console.error(`❌ Erreur email pour ${machine.name}:`, err.message);
  }
}

async function sendFailureAlert(machine) {
  const destinataire = await getEmailDestinataire(machine.technicienId);

  const htmlContent = `
    <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
      <div style="background-color: #ef4444; padding: 20px; border-radius: 8px 8px 0 0;">
        <h1 style="color: white; margin: 0; font-size: 20px;">🚨 Machine défaillante !</h1>
      </div>
      <div style="background: white; padding: 24px; border: 1px solid #e5e7eb; border-radius: 0 0 8px 8px;">
        <p style="font-size: 16px; color: #374151;">
          Bonjour ${destinataire.name},<br><br>
          La machine <strong>${machine.name}</strong> vient de passer en état <strong>défaillant</strong>.
        </p>
        <table style="width: 100%; border-collapse: collapse; margin: 16px 0;">
          <tr style="background: #f9fafb;">
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Machine</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${machine.name}</td>
          </tr>
          <tr>
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Type</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${machine.type || '—'}</td>
          </tr>
          <tr style="background: #f9fafb;">
            <td style="padding: 10px; border: 1px solid #e5e7eb; font-weight: bold;">Emplacement</td>
            <td style="padding: 10px; border: 1px solid #e5e7eb;">${machine.location || '—'}</td>
          </tr>
        </table>
        <p style="color: #6b7280; font-size: 14px;">
          Une intervention urgente est peut-être nécessaire.
        </p>
      </div>
      <p style="text-align: center; color: #9ca3af; font-size: 12px; margin-top: 16px;">
        Maintenance CCGQ — Alerte automatique
      </p>
    </div>
  `;

  try {
    await sendEmail(destinataire.email, destinataire.name, `🚨 Machine défaillante — ${machine.name}`, htmlContent);
    console.log(`✅ Alerte défaillance envoyée à ${destinataire.email} pour ${machine.name}`);
  } catch (err) {
    console.error(`❌ Erreur email défaillance:`, err.message);
  }
}

// Vérification automatique chaque jour à 8h00
cron.schedule('0 8 * * *', () => {
  console.log('🔍 Vérification des maintenances à venir...');
  const today = new Date();

  db.all('SELECT * FROM machines', [], async (err, machines) => {
    if (err) return console.error('Erreur lecture machines:', err);

    for (const machine of machines) {
      if (!machine.nextMaintenance) continue;
      const nextDate = new Date(machine.nextMaintenance);
      const diffDays = Math.ceil((nextDate - today) / (1000 * 60 * 60 * 24));

      if (diffDays === 3) await sendMaintenanceAlert(machine, 3);
      if (diffDays === 0) await sendMaintenanceAlert(machine, 0);
    }
  });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Serveur démarré sur http://localhost:${PORT}`);
});