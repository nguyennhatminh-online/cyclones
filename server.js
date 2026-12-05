const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

// Tạo thư mục uploads lưu ảnh/video thật
const uploadDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadDir),
  filename: (_, file, cb) => cb(null, Date.now() + '-' + file.originalname.replace(/\s+/g, '_'))
});
const upload = multer({ storage });

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Khởi tạo Cơ sở dữ liệu SQLite vĩnh viễn
const db = new sqlite3.Database('./cyclones.db');
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    dob TEXT,
    gender_identity TEXT,
    sexual_orientation TEXT,
    nationality TEXT,
    timezone TEXT,
    avatar TEXT DEFAULT 'https://placehold.co/100x100/06b6d4/ffffff?text=C',
    balance REAL DEFAULT 25.0,
    is_pro INTEGER DEFAULT 0
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    author_name TEXT,
    author_avatar TEXT,
    content TEXT,
    media_url TEXT,
    media_type TEXT,
    likes INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id TEXT,
    sender_name TEXT,
    text TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
});

// API Đăng ký tài khoản thật
app.post('/api/register', async (req, res) => {
  const { name, email, password, dob, genderIdentity, sexualOrientation, nationality, timezone } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: 'Vui lòng điền đủ thông tin!' });
  try {
    const hashed = await bcrypt.hash(password, 10);
    db.run(
      `INSERT INTO users (name, email, password, dob, gender_identity, sexual_orientation, nationality, timezone)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [name, email, hashed, dob, genderIdentity, sexualOrientation, nationality, timezone],
      function (err) {
        if (err) return res.status(400).json({ error: 'Email đã tồn tại!' });
        res.json({ id: this.lastID, name, email, balance: 25.0, is_pro: 0 });
      }
    );
  } catch (e) {
    res.status(500).json({ error: 'Lỗi máy chủ!' });
  }
});

// API Đăng nhập
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
    if (err || !user) return res.status(401).json({ error: 'Sai email hoặc mật khẩu!' });
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Sai email hoặc mật khẩu!' });
    delete user.password;
    res.json(user);
  });
});

// API Lấy danh sách bài viết
app.get('/api/posts', (req, res) => {
  db.all(`SELECT * FROM posts ORDER BY id DESC LIMIT 50`, [], (err, rows) => res.json(rows || []));
});

// API Đăng bài viết kèm ảnh/video thật
app.post('/api/posts', upload.single('media'), (req, res) => {
  const { userId, authorName, authorAvatar, content, mediaType } = req.body;
  const mediaUrl = req.file ? `/uploads/${req.file.filename}` : '';
  db.run(
    `INSERT INTO posts (user_id, author_name, author_avatar, content, media_url, media_type) VALUES (?, ?, ?, ?, ?, ?)`,
    [userId, authorName, authorAvatar, content, mediaUrl, mediaType || 'text'],
    function (err) {
      if (err) return res.status(500).json({ error: err.message });
      const newPost = {
        id: this.lastID,
        user_id: userId,
        author_name: authorName,
        author_avatar: authorAvatar,
        content,
        media_url: mediaUrl,
        media_type: mediaType || 'text',
        likes: 0
      };
      io.emit('new_post', newPost);
      res.json(newPost);
    }
  );
});

// API Nâng cấp gói Pro
app.post('/api/upgrade-pro', (req, res) => {
  const { userId, cost } = req.body;
  db.get(`SELECT balance FROM users WHERE id = ?`, [userId], (err, row) => {
    if (!row || row.balance < cost) return res.status(400).json({ error: 'Số dư không đủ!' });
    db.run(`UPDATE users SET balance = balance - ?, is_pro = 1 WHERE id = ?`, [cost, userId], () => {
      res.json({ success: true, is_pro: 1, newBalance: row.balance - cost });
    });
  });
});

// WEBSOCKET 2 CHIỀU REAL-TIME
const onlineUsers = new Map();

io.on('connection', (socket) => {
  socket.on('user_online', (user) => {
    onlineUsers.set(socket.id, user);
    io.emit('online_list', Array.from(onlineUsers.values()));
  });

  socket.on('join_room', (roomId) => {
    socket.join(roomId);
    db.all(`SELECT * FROM messages WHERE room_id = ? ORDER BY id ASC LIMIT 100`, [roomId], (_, rows) => {
      socket.emit('room_history', rows || []);
    });
  });

  socket.on('send_message', (data) => {
    const { roomId, senderName, text } = data;
    db.run(`INSERT INTO messages (room_id, sender_name, text) VALUES (?, ?, ?)`, [roomId, senderName, text]);
    io.to(roomId).emit('receive_message', { roomId, senderName, text, time: new Date().toLocaleTimeString() });
  });

  socket.on('chess_move', (moveData) => {
    socket.broadcast.emit('chess_move', moveData);
  });

  socket.on('disconnect', () => {
    onlineUsers.delete(socket.id);
    io.emit('online_list', Array.from(onlineUsers.values()));
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Cyclones Server đang chạy tại cổng ${PORT}`));
