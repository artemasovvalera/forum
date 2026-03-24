require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const TelegramBot = require('node-telegram-bot-api');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const db = new Database('database.db');

const WEBHOOK_URL = process.env.WEBHOOK_URL;
const bot = WEBHOOK_URL
  ? new TelegramBot(process.env.BOT_TOKEN)
  : new TelegramBot(process.env.BOT_TOKEN, { polling: true });

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    tg_id TEXT UNIQUE,
    username TEXT,
    first_name TEXT,
    verified INTEGER DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    username TEXT,
    text TEXT,
    source TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

if (WEBHOOK_URL) {
  bot.setWebHook(`${WEBHOOK_URL}/bot${process.env.BOT_TOKEN}`);
  app.post(`/bot${process.env.BOT_TOKEN}`, (req, res) => {
    bot.processUpdate(req.body);
    res.sendStatus(200);
  });
}

app.post('/auth/telegram', async (req, res) => {
  const data = req.body;
  const secret = crypto.createHash('sha256').update(process.env.BOT_TOKEN).digest();
  const checkString = Object.keys(data).filter(k => k !== 'hash').sort().map(k => `${k}=${data[k]}`).join('\n');
  const hmac = crypto.createHmac('sha256', secret).update(checkString).digest('hex');
  if (hmac !== data.hash) return res.status(403).json({ error: 'Неверная подпись' });
  const tgId = String(data.id);
  try {
    const member = await bot.getChatMember(process.env.GROUP_ID, tgId);
    const allowed = ['member','administrator','creator'].includes(member.status);
    if (!allowed) return res.status(403).json({ error: 'Вы не участник группы' });
    db.prepare(`INSERT OR REPLACE INTO users (tg_id, username, first_name, verified) VALUES (?, ?, ?, 1)`).run(tgId, data.username || '', data.first_name || '');
    res.json({ ok: true, user: { tg_id: tgId, username: data.username, first_name: data.first_name } });
  } catch(e) {
    res.status(403).json({ error: 'Не удалось проверить членство' });
  }
});

app.get('/api/messages', (req, res) => {
  const msgs = db.prepare('SELECT * FROM messages ORDER BY created_at DESC LIMIT 100').all();
  res.json(msgs.reverse());
});

bot.on('message', (msg) => {
  if (String(msg.chat.id) !== process.env.GROUP_ID) return;
  if (!msg.text) return;
  const username = msg.from.username || msg.from.first_name;
  db.prepare('INSERT INTO messages (user_id, username, text, source) VALUES (?, ?, ?, ?)').run(String(msg.from.id), username, msg.text, 'messenger');
  io.emit('message', { username, text: msg.text, source: 'messenger', created_at: new Date().toISOString() });
});

io.on('connection', (socket) => {
  socket.on('send_message', (data) => {
    if (!data.user || !data.text) return;
    const name = data.user.username || data.user.first_name;
    db.prepare('INSERT INTO messages (user_id, username, text, source) VALUES (?, ?, ?, ?)').run(data.user.tg_id, name, data.text, 'web');
    io.emit('message', { username: name, text: data.text, source: 'web', created_at: new Date().toISOString() });
    bot.sendMessage(process.env.GROUP_ID, `${name}: ${data.text}`);
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Сервер запущен на порту ${PORT}`));
