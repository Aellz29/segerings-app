import crypto from 'node:crypto';
import fs from 'node:fs';

const [email, password, role = 'owner'] = process.argv.slice(2);
if (!email || !password || !['owner', 'cashier'].includes(role)) {
  console.error('Cara pakai: node scripts/make-admin.mjs <email> <password> <owner|cashier>');
  process.exit(1);
}
if (password.length < 8) {
  console.error('Password minimal 8 karakter.');
  process.exit(1);
}

const salt = crypto.randomBytes(16);
const iterations = 50000;
const derived = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
const hash = `pbkdf2$${iterations}$${salt.toString('hex')}$${derived.toString('hex')}`;
const safeEmail = email.trim().toLowerCase().replaceAll("'", "''");

const sql = `INSERT INTO admins (email, password_hash, role)
VALUES ('${safeEmail}', '${hash}', '${role}')
ON CONFLICT(email) DO UPDATE SET password_hash = excluded.password_hash, role = excluded.role;\n`;

fs.writeFileSync('admin_seed.sql', sql, 'utf8');
console.log(`admin_seed.sql siap untuk ${safeEmail} (${role})`);