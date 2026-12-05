require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  maxHttpBufferSize: 35e6,
  cors: { origin: '*' }
});

const PORT = process.env.PORT || 3000;
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET || 'cyclones_secret_key_change_in_render';

app.use(cors());
app.use(express.json({ limit: '35mb' }));
app.use(express.urlencoded({ limit: '35mb', extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// ==================== MONGODB SCHEMAS ====================
const txLogSchema = new mongoose.Schema({
  type: { type: String, required: true }, // 'topup' | 'game_win' | 'game_loss' | 'pro_monthly' | 'pro_yearly'
  amount: { type: Number, required: true }, // positive or negative
  note: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now }
}, { _id: false });

const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, trim: true },
  passwordHash: { type: String, required: true },
  displayName: { type: String, default: '' },
  bio: { type: String, default: '' },
  email: { type: String, default: '' },
  phone: { type: String, default: '' },
  provider: { type: String, default: 'local' },
  dob: { type: String, default: '' },
  genderIdentity: { type: String, default: '' },
  orientation: { type: String, default: '' },
  nationality: { type: String, default: '' },
  timezone: { type: String, default: '' },
  battery: { type: String, default: '' },
  deviceTime: { type: String, default: '' },
  avatar: { type: String, default: '' },
  cover: { type: String, default: '' },
  balance: { type: Number, default: 100 },
  transactions: { type: [txLogSchema], default: [] },
  isPro: { type: Boolean, default: false },
  proPlan: { type: String, default: '' },
  proExpiresAt: { type: Date, default: null },
  friends: [{ type: String }],
  blocked: [{ type: String }],
  online: { type: Boolean, default: false },
  lastSeen: { type: Date, default: Date.now }
}, { timestamps: true });

const postSchema = new mongoose.Schema({
  author: { type: String, required: true },
  authorName: { type: String, required: true },
  authorAvatar: { type: String, default: '' },
  isPro: { type: Boolean, default: false },
  content: { type: String, default: '' },
  mediaType: { type: String, default: 'none' }, // none | image | video | movie
  mediaUrl: { type: String, default: '' },
  likes: [{ type: String }],
  comments: [{
    user: String,
    userName: String,
    text: String,
    createdAt: { type: Date, default: Date.now }
  }]
}, { timestamps: true });

const messageSchema = new mongoose.Schema({
  roomId: { type: String, required: true, index: true },
  sender: { type: String, required: true },
  senderName: { type: String, required: true },
  senderPro: { type: Boolean, default: false },
  text: { type: String, default: '' },
  mediaUrl: { type: String, default: '' },
  mediaType: { type: String, default: 'none' }
}, { timestamps: true });

const groupSchema = new mongoose.Schema({
  groupId: { type: String, required: true, unique: true },
  name: { type: String, required: true },
  creator: { type: String, required: true },
  members: [{ type: String }]
}, { timestamps: true });

const User = mongoose.model('User', userSchema);
const Post = mongoose.model('Post', postSchema);
const Message = mongoose.model('Message', messageSchema);
const Group = mongoose.model('Group', groupSchema);

function sanitizeUser(u) {
  if (!u) return null;
  const obj = u.toObject ? u.toObject() : { ...u };
  delete obj.passwordHash;
  if (Array.isArray(obj.transactions)) {
    obj.transactions = [...obj.transactions].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 50);
  }
  return obj;
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Chưa đăng nhập' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Phiên đăng nhập hết hạn' });
  }
}

// ==================== AUTH & PROFILE ROUTES ====================
app.post('/api/auth/register', async (req, res) => {
  try {
    const {
      username, password, displayName, bio, email, phone, provider,
      dob, genderIdentity, orientation, nationality,
      timezone, battery, deviceTime
    } = req.body;

    const cleanUser = (username || '').trim().toLowerCase();
    if (!cleanUser || !password) {
      return res.status(400).json({ error: 'Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu' });
    }
    if (!/^[a-z0-9_.-]{3,24}$/.test(cleanUser)) {
      return res.status(400).json({ error: 'Tên đăng nhập gồm 3–24 ký tự (chữ thường, số, _, ., -)' });
    }
    if (password.length < 4) {
      return res.status(400).json({ error: 'Mật khẩu tối thiểu 4 ký tự' });
    }

    const exists = await User.findOne({ username: cleanUser });
    if (exists) {
      return res.status(409).json({ error: 'Tên đăng nhập đã tồn tại' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const created = await User.create({
      username: cleanUser,
      passwordHash,
      displayName: (displayName || '').trim() || cleanUser,
      bio: (bio || '').trim(),
      email: (email || '').trim(),
      phone: (phone || '').trim(),
      provider: provider || 'local',
      dob: dob || '',
      genderIdentity: genderIdentity || '',
      orientation: orientation || '',
      nationality: nationality || '',
      timezone: timezone || '',
      battery: battery || '',
      deviceTime: deviceTime || '',
      balance: 100,
      transactions: [{ type: 'topup', amount: 100, note: 'Số dư khởi tạo tài khoản Cyclones' }],
      online: true
    });

    const token = jwt.sign({ id: created._id, username: created.username }, JWT_SECRET, { expiresIn: '30d' });
    io.emit('user:updated', sanitizeUser(created));
    return res.status(201).json({ token, user: sanitizeUser(created) });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi máy chủ khi đăng ký: ' + err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password, timezone, battery, deviceTime } = req.body;
    const cleanUser = (username || '').trim().toLowerCase();
    if (!cleanUser || !password) {
      return res.status(400).json({ error: 'Vui lòng nhập tên đăng nhập và mật khẩu' });
    }

    const user = await User.findOne({ username: cleanUser });
    if (!user) {
      return res.status(401).json({ error: 'Tài khoản không tồn tại' });
    }

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      return res.status(401).json({ error: 'Mật khẩu không chính xác' });
    }

    if (timezone) user.timezone = timezone;
    if (battery) user.battery = battery;
    if (deviceTime) user.deviceTime = deviceTime;
    user.online = true;
    user.lastSeen = new Date();
    await user.save();

    const token = jwt.sign({ id: user._id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });
    io.emit('user:updated', sanitizeUser(user));
    return res.json({ token, user: sanitizeUser(user) });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi đăng nhập: ' + err.message });
  }
});

app.get('/api/me', authMiddleware, async (req, res) => {
  const user = await User.findOne({ username: req.user.username });
  if (!user) return res.status(404).json({ error: 'Không tìm thấy người dùng' });
  return res.json({ user: sanitizeUser(user) });
});

app.get('/api/bootstrap', authMiddleware, async (req, res) => {
  try {
    const me = await User.findOne({ username: req.user.username });
    if (!me) return res.status(404).json({ error: 'Không tìm thấy tài khoản' });

    const allUsers = await User.find({ username: { $nin: me.blocked || [] } }).select('-passwordHash');
    const visibleUsers = allUsers.filter(u => !(u.blocked || []).includes(me.username));

    const posts = await Post.find({ author: { $nin: me.blocked || [] } }).sort({ createdAt: -1 }).limit(120);
    const groups = await Group.find({ members: me.username }).sort({ createdAt: -1 });
    const globalMessages = await Message.find({ roomId: 'global', sender: { $nin: me.blocked || [] } })
      .sort({ createdAt: 1 })
      .limit(120);

    return res.json({
      me: sanitizeUser(me),
      users: visibleUsers.map(sanitizeUser),
      posts,
      groups,
      globalMessages
    });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi tải dữ liệu: ' + err.message });
  }
});

app.put('/api/profile', authMiddleware, async (req, res) => {
  try {
    const me = await User.findOne({ username: req.user.username });
    if (!me) return res.status(404).json({ error: 'Không tìm thấy tài khoản' });

    const fields = ['displayName', 'bio', 'dob', 'genderIdentity', 'orientation', 'nationality', 'avatar', 'cover', 'email', 'phone'];
    fields.forEach(f => {
      if (typeof req.body[f] === 'string') {
        me[f] = req.body[f];
      }
    });
    await me.save();

    if (req.body.avatar || req.body.displayName) {
      await Post.updateMany(
        { author: me.username },
        { $set: { authorAvatar: me.avatar, authorName: me.displayName || me.username } }
      );
      io.emit('posts:refresh');
    }

    io.emit('user:updated', sanitizeUser(me));
    return res.json({ user: sanitizeUser(me) });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi cập nhật hồ sơ: ' + err.message });
  }
});

// ==================== SOCIAL GRAPH ====================
app.post('/api/social/action', authMiddleware, async (req, res) => {
  try {
    const { targetUsername, action } = req.body;
    const target = (targetUsername || '').trim().toLowerCase();
    if (!target || target === req.user.username) {
      return res.status(400).json({ error: 'Người dùng mục tiêu không hợp lệ' });
    }

    const me = await User.findOne({ username: req.user.username });
    const other = await User.findOne({ username: target });
    if (!me || !other) return res.status(404).json({ error: 'Không tìm thấy người dùng' });

    if (action === 'friend') {
      if (!me.friends.includes(target)) me.friends.push(target);
      if (!other.friends.includes(me.username)) other.friends.push(me.username);
    } else if (action === 'unfriend') {
      me.friends = me.friends.filter(u => u !== target);
      other.friends = other.friends.filter(u => u !== me.username);
    } else if (action === 'block') {
      if (!me.blocked.includes(target)) me.blocked.push(target);
      me.friends = me.friends.filter(u => u !== target);
      other.friends = other.friends.filter(u => u !== me.username);
    } else if (action === 'unblock') {
      me.blocked = me.blocked.filter(u => u !== target);
    }

    await me.save();
    await other.save();

    io.emit('user:updated', sanitizeUser(me));
    io.emit('user:updated', sanitizeUser(other));
    return res.json({ me: sanitizeUser(me), target: sanitizeUser(other) });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi thao tác kết nối: ' + err.message });
  }
});

// ==================== POSTS, LIKES, COMMENTS & DELETE ====================
app.post('/api/posts', authMiddleware, async (req, res) => {
  try {
    const me = await User.findOne({ username: req.user.username });
    const { content, mediaType, mediaUrl } = req.body;
    if ((!content || !content.trim()) && !mediaUrl) {
      return res.status(400).json({ error: 'Bài viết cần có nội dung hoặc tệp đính kèm' });
    }

    const post = await Post.create({
      author: me.username,
      authorName: me.displayName || me.username,
      authorAvatar: me.avatar || '',
      isPro: !!me.isPro,
      content: (content || '').trim(),
      mediaType: mediaUrl ? (mediaType || 'image') : 'none',
      mediaUrl: mediaUrl || ''
    });

    io.emit('post:new', post);
    return res.status(201).json({ post });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi đăng bài: ' + err.message });
  }
});

app.delete('/api/posts/:id', authMiddleware, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Không tìm thấy bài viết' });
    if (post.author !== req.user.username) {
      return res.status(403).json({ error: 'Bạn chỉ có thể xóa bài viết của chính mình' });
    }
    await Post.deleteOne({ _id: post._id });
    io.emit('post:deleted', { id: String(post._id) });
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi xóa bài viết: ' + err.message });
  }
});

app.post('/api/posts/:id/like', authMiddleware, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Không tìm thấy bài viết' });

    const idx = post.likes.indexOf(req.user.username);
    if (idx === -1) post.likes.push(req.user.username);
    else post.likes.splice(idx, 1);

    await post.save();
    io.emit('post:updated', post);
    return res.json({ post });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi thả tim: ' + err.message });
  }
});

app.post('/api/posts/:id/comment', authMiddleware, async (req, res) => {
  try {
    const me = await User.findOne({ username: req.user.username });
    const text = (req.body.text || '').trim();
    if (!text) return res.status(400).json({ error: 'Nội dung bình luận trống' });

    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ error: 'Không tìm thấy bài viết' });

    post.comments.push({
      user: me.username,
      userName: me.displayName || me.username,
      text
    });
    await post.save();
    io.emit('post:updated', post);
    return res.json({ post });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi bình luận: ' + err.message });
  }
});

// ==================== MESSAGES & GROUPS ====================
app.get('/api/messages/:roomId', authMiddleware, async (req, res) => {
  try {
    const me = await User.findOne({ username: req.user.username });
    const messages = await Message.find({
      roomId: req.params.roomId,
      sender: { $nin: me.blocked || [] }
    }).sort({ createdAt: 1 }).limit(150);
    return res.json({ messages });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi tải tin nhắn: ' + err.message });
  }
});

app.post('/api/groups', authMiddleware, async (req, res) => {
  try {
    const name = (req.body.name || '').trim();
    const membersInput = Array.isArray(req.body.members) ? req.body.members : [];
    if (!name) return res.status(400).json({ error: 'Vui lòng nhập tên nhóm chat' });

    const uniqueMembers = Array.from(new Set([
      req.user.username,
      ...membersInput.map(m => String(m).trim().toLowerCase()).filter(Boolean)
    ]));
    const groupId = 'group_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6);

    const group = await Group.create({
      groupId,
      name,
      creator: req.user.username,
      members: uniqueMembers
    });

    io.emit('group:created', group);
    return res.status(201).json({ group });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi tạo nhóm chat: ' + err.message });
  }
});

// ==================== WALLET, GAMES & PRO PLAN ====================
app.post('/api/wallet/topup', authMiddleware, async (req, res) => {
  try {
    const amount = Number(req.body.amount);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 100000) {
      return res.status(400).json({ error: 'Số tiền nạp không hợp lệ' });
    }
    const me = await User.findOne({ username: req.user.username });
    me.balance = Number((me.balance + amount).toFixed(2));
    me.transactions.push({
      type: 'topup',
      amount,
      note: `Nạp số dư +$${amount}`
    });
    await me.save();
    io.emit('user:updated', sanitizeUser(me));
    return res.json({ user: sanitizeUser(me) });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi nạp số dư: ' + err.message });
  }
});

app.post('/api/game/bettle', authMiddleware, async (req, res) => {
  try {
    const { gameType, stake, won } = req.body;
    const bet = Number(stake);
    if (!Number.isFinite(bet) || bet <= 0) {
      return res.status(400).json({ error: 'Mức cược không hợp lệ' });
    }

    const me = await User.findOne({ username: req.user.username });
    if (me.balance < bet) {
      return res.status(400).json({ error: 'Số dư không đủ để đặt cược' });
    }

    const delta = won ? bet : -bet;
    me.balance = Number(Math.max(0, me.balance + delta).toFixed(2));
    me.transactions.push({
      type: won ? 'game_win' : 'game_loss',
      amount: delta,
      note: `${gameType || 'game'}: ${won ? 'Thắng' : 'Thua'} $${bet}`
    });
    await me.save();

    io.emit('user:updated', sanitizeUser(me));
    return res.json({ user: sanitizeUser(me), gameType, delta });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi cập nhật kết quả trò chơi: ' + err.message });
  }
});

app.post('/api/pro/subscribe', authMiddleware, async (req, res) => {
  try {
    const { cycle, cardLast4 } = req.body;
    const price = cycle === 'yearly' ? 50 : 5;
    const days = cycle === 'yearly' ? 365 : 30;

    const me = await User.findOne({ username: req.user.username });
    if (me.balance < price) {
      return res.status(400).json({
        error: `Số dư hiện tại ($${me.balance}) chưa đủ $${price} cho gói ${cycle === 'yearly' ? 'Năm' : 'Tháng'}`
      });
    }

    me.balance = Number((me.balance - price).toFixed(2));
    me.isPro = true;
    me.proPlan = cycle === 'yearly'
      ? `yearly_50_card_${cardLast4 || 'wallet'}`
      : `monthly_5_card_${cardLast4 || 'wallet'}`;
    me.proExpiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
    me.transactions.push({
      type: cycle === 'yearly' ? 'pro_yearly' : 'pro_monthly',
      amount: -price,
      note: `Kích hoạt Cyclones Pro (${cycle === 'yearly' ? 'Năm $50' : 'Tháng $5'})`
    });
    await me.save();

    io.emit('user:updated', sanitizeUser(me));
    return res.json({ user: sanitizeUser(me), charged: price });
  } catch (err) {
    return res.status(500).json({ error: 'Lỗi thanh toán gói Pro: ' + err.message });
  }
});

// ==================== SOCKET.IO 2-WAY REAL-TIME ====================
io.use(async (socket, next) => {
  try {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (!token) return next(new Error('Unauthorized'));
    const decoded = jwt.verify(token, JWT_SECRET);
    socket.user = decoded;
    next();
  } catch (err) {
    next(new Error('Unauthorized'));
  }
});

io.on('connection', async (socket) => {
  const username = socket.user.username;
  socket.join('global');
  socket.join(`user_${username}`);

  const user = await User.findOneAndUpdate(
    { username },
    { online: true, lastSeen: new Date() },
    { new: true }
  );
  if (user) io.emit('user:updated', sanitizeUser(user));

  socket.on('room:join', (roomId) => {
    if (roomId) socket.join(roomId);
  });

  socket.on('chat:typing', ({ roomId }) => {
    if (roomId) {
      socket.to(roomId).emit('chat:typing', { username, roomId });
    }
  });

  socket.on('chat:message', async ({ roomId, text, mediaUrl, mediaType }) => {
    try {
      const targetRoom = roomId || 'global';
      const cleanText = (text || '').trim();
      if (!cleanText && !mediaUrl) return;

      const senderDoc = await User.findOne({ username });
      const msg = await Message.create({
        roomId: targetRoom,
        sender: username,
        senderName: (senderDoc && senderDoc.displayName) || username,
        senderPro: !!(senderDoc && senderDoc.isPro),
        text: cleanText,
        mediaUrl: mediaUrl || '',
        mediaType: mediaUrl ? (mediaType || 'image') : 'none'
      });

      io.to(targetRoom).emit('chat:message', msg);
    } catch (err) {
      socket.emit('error:msg', err.message);
    }
  });

  socket.on('game:move', ({ roomId, gameType, moveData }) => {
    if (roomId) {
      socket.to(roomId).emit('game:move', {
        from: username,
        gameType,
        moveData
      });
    }
  });

  socket.on('call:signal', ({ toUsername, signalType, payload }) => {
    if (toUsername) {
      io.to(`user_${toUsername.toLowerCase()}`).emit('call:signal', {
        from: username,
        signalType,
        payload
      });
    }
  });

  socket.on('disconnect', async () => {
    const offlineUser = await User.findOneAndUpdate(
      { username },
      { online: false, lastSeen: new Date() },
      { new: true }
    );
    if (offlineUser) io.emit('user:updated', sanitizeUser(offlineUser));
  });
});

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    dbConnected: mongoose.connection.readyState === 1,
    timestamp: new Date().toISOString()
  });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

async function startServer() {
  if (!MONGODB_URI) {
    console.error('THIẾU BIẾN MÔI TRƯỜNG MONGODB_URI! Hãy thêm MONGODB_URI vào Environment Variables trên Render.');
    process.exit(1);
  }
  await mongoose.connect(MONGODB_URI);
  console.log('Đã kết nối thành công tới MongoDB Atlas');
  server.listen(PORT, () => {
    console.log(`Cyclones server đang chạy tại cổng ${PORT}`);
  });
}

startServer();
