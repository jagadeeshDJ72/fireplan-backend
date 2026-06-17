require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const mongoose   = require('mongoose');
const rateLimit  = require('express-rate-limit');
const nodemailer = require('nodemailer');

const app  = express();
const PORT = process.env.PORT || 3001;

// ── MIDDLEWARE ──
app.use(helmet());
app.use(cors({
  origin: [
    'https://fireplan.in',
    'https://www.fireplan.in',
    'https://fireplan.vercel.app',
    'http://localhost:3000',
    'http://127.0.0.1:5500',  // Live Server dev
  ],
  credentials: true
}));
app.use(express.json({ limit: '10kb' }));

// Rate limiting
const authLimiter = rateLimit({ windowMs: 15*60*1000, max: 10, message: { error: 'Too many attempts, try again in 15 minutes' } });
const generalLimiter = rateLimit({ windowMs: 15*60*1000, max: 100 });
app.use('/api/', generalLimiter);
app.use('/api/auth/', authLimiter);

// ── MONGODB ──
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => console.error('❌ MongoDB error:', err.message));

// ── SCHEMAS ──
const userSchema = new mongoose.Schema({
  name:      { type: String, required: true, trim: true, maxlength: 100 },
  email:     { type: String, required: true, unique: true, lowercase: true, trim: true },
  password:  { type: String, required: true, minlength: 6 },
  plan:      { type: String, enum: ['free', 'pro'], default: 'free' },
  downloads: { type: Number, default: 0 },
  verified:  { type: Boolean, default: false },
  joinedAt:  { type: Date, default: Date.now },
  lastLogin: { type: Date },
});
const User = mongoose.model('User', userSchema);

const downloadSchema = new mongoose.Schema({
  userId:     { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  calculator: String,
  createdAt:  { type: Date, default: Date.now }
});
const Download = mongoose.model('Download', downloadSchema);

const contactSchema = new mongoose.Schema({
  name: String, email: String, message: String,
  createdAt: { type: Date, default: Date.now }
});
const Contact = mongoose.model('Contact', contactSchema);

// ── JWT HELPER ──
const JWT_SECRET = process.env.JWT_SECRET || 'fireplan-dev-secret-change-in-prod';
const signToken  = (id) => jwt.sign({ id }, JWT_SECRET, { expiresIn: '30d' });
const verifyToken = (token) => jwt.verify(token, JWT_SECRET);

// Auth middleware
const requireAuth = (req, res, next) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'No token' });
    req.user = verifyToken(token);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
};

// ── EMAIL HELPER ──
const transporter = nodemailer.createTransport({
  host:   process.env.SMTP_HOST   || 'smtp.gmail.com',
  port:   process.env.SMTP_PORT   || 587,
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  }
});

async function sendWelcomeEmail(name, email) {
  if (!process.env.SMTP_USER) return; // skip in dev
  try {
    await transporter.sendMail({
      from:    `"FirePlan.in" <${process.env.SMTP_USER}>`,
      to:      email,
      subject: `Welcome to FirePlan.in, ${name}! 🔥`,
      html: `
        <div style="font-family:sans-serif;max-width:480px;margin:0 auto">
          <div style="background:#1B6B45;padding:24px;border-radius:8px 8px 0 0">
            <h1 style="color:white;margin:0;font-size:22px">Fire<span style="color:#C8860A">Plan</span>.in</h1>
          </div>
          <div style="background:#F6FAF7;padding:28px;border-radius:0 0 8px 8px;border:1px solid #D6E8DC">
            <p>Hi ${name},</p>
            <p>Welcome to FirePlan.in — India's most complete FIRE calculator suite.</p>
            <p>Your free account gives you:</p>
            <ul>
              <li>✅ PDF download for all 15 calculators</li>
              <li>✅ Year-by-year projections</li>
              <li>✅ Personalised FIRE reports</li>
            </ul>
            <a href="https://fireplan.in" style="display:inline-block;background:#1B6B45;color:white;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;margin-top:8px">Start calculating →</a>
            <p style="margin-top:20px;font-size:12px;color:#6B7D72">You can unsubscribe any time. Not investment advice.</p>
          </div>
        </div>`,
    });
  } catch (e) {
    console.log('Email send skipped:', e.message);
  }
}

// ── ROUTES ──

// Health check
app.get('/api/health', (req, res) => res.json({ status: 'ok', service: 'FirePlan API' }));

// ── SIGNUP ──
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: 'All fields required' });
    if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Invalid email' });

    const exists = await User.findOne({ email });
    if (exists) return res.status(409).json({ error: 'Email already registered. Please log in.' });

    const hashed = await bcrypt.hash(password, 12);
    const user   = await User.create({ name, email, password: hashed });
    const token  = signToken(user._id);

    sendWelcomeEmail(name, email); // fire and forget

    res.status(201).json({
      token,
      user: { id: user._id, name: user.name, email: user.email, plan: user.plan }
    });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── LOGIN ──
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

    const user = await User.findOne({ email });
    if (!user) return res.status(401).json({ error: 'No account found with this email' });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Incorrect password' });

    user.lastLogin = new Date();
    await user.save();
    const token = signToken(user._id);

    res.json({
      token,
      user: { id: user._id, name: user.name, email: user.email, plan: user.plan }
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── GET CURRENT USER ──
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── RECORD DOWNLOAD ──
app.post('/api/downloads/record', requireAuth, async (req, res) => {
  try {
    const { calculator } = req.body;
    await Download.create({ userId: req.user.id, calculator });
    await User.findByIdAndUpdate(req.user.id, { $inc: { downloads: 1 } });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── DOWNLOAD STATS (for logged-in user) ──
app.get('/api/downloads/stats', requireAuth, async (req, res) => {
  try {
    const downloads = await Download.find({ userId: req.user.id })
      .sort({ createdAt: -1 }).limit(20);
    res.json({ downloads });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── CONTACT FORM ──
app.post('/api/contact', async (req, res) => {
  try {
    const { name, email, message } = req.body;
    if (!name || !email || !message) return res.status(400).json({ error: 'All fields required' });
    await Contact.create({ name, email, message });
    // Forward to inbox
    if (process.env.SMTP_USER) {
      await transporter.sendMail({
        from: `"FirePlan Contact" <${process.env.SMTP_USER}>`,
        to:   process.env.SMTP_USER,
        subject: `FirePlan contact from ${name}`,
        text: `From: ${name} <${email}>\n\n${message}`
      });
    }
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// ── ADMIN STATS (protect with env secret in prod) ──
app.get('/api/admin/stats', async (req, res) => {
  const key = req.headers['x-admin-key'];
  if (key !== process.env.ADMIN_KEY) return res.status(403).json({ error: 'Forbidden' });
  try {
    const users     = await User.countDocuments();
    const downloads = await Download.countDocuments();
    const recent    = await User.find().sort({ joinedAt: -1 }).limit(10).select('name email joinedAt plan');
    res.json({ users, downloads, recent });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

app.listen(PORT, () => console.log(`🔥 FirePlan API running on port ${PORT}`));
