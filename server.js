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
    'https://middleclassmoney.in',
    'https://www.middleclassmoney.in',
    'https://fireplan.in',
    'https://www.fireplan.in',
    'https://fireplan.vercel.app',
    'http://localhost:3000',
    'http://127.0.0.1:5500',
  ],
  credentials: true
}));
app.use(express.json({ limit: '50kb' }));

// Rate limiting
const authLimiter    = rateLimit({ windowMs: 15*60*1000, max: 10,  message: { error: 'Too many attempts, try again in 15 minutes' } });
const generalLimiter = rateLimit({ windowMs: 15*60*1000, max: 100 });
const adminLimiter   = rateLimit({ windowMs: 15*60*1000, max: 30  });
app.use('/api/', generalLimiter);
app.use('/api/auth/', authLimiter);
app.use('/api/admin/', adminLimiter);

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

// ── BLOG SCHEMA ──
const blogSchema = new mongoose.Schema({
  title:       { type: String, required: true, trim: true },
  slug:        { type: String, required: true, unique: true, lowercase: true, trim: true },
  excerpt:     { type: String, required: true, maxlength: 300 },
  content:     { type: String, required: true },   // HTML content
  category:    { type: String, required: true },
  tags:        [String],
  coverImage:  { type: String, default: '' },
  published:   { type: Boolean, default: false },
  publishedAt: { type: Date },
  createdAt:   { type: Date, default: Date.now },
  updatedAt:   { type: Date, default: Date.now },
  views:       { type: Number, default: 0 },
  readTime:    { type: Number, default: 5 },       // minutes
});
const Blog = mongoose.model('Blog', blogSchema);

// ── JWT HELPER ──
const JWT_SECRET  = process.env.JWT_SECRET  || 'fireplan-dev-secret-change-in-prod';
const ADMIN_KEY   = process.env.ADMIN_KEY   || 'admin-dev-key';
const signToken   = (id) => jwt.sign({ id }, JWT_SECRET, { expiresIn: '30d' });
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

// Admin middleware
const requireAdmin = (req, res, next) => {
  const key = req.headers['x-admin-key'];
  if (key !== ADMIN_KEY) return res.status(403).json({ error: 'Forbidden' });
  next();
};

// ── EMAIL HELPER ──
const transporter = nodemailer.createTransport({
  host:   process.env.SMTP_HOST || 'smtp.gmail.com',
  port:   process.env.SMTP_PORT || 587,
  secure: false,
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
});

async function sendWelcomeEmail(name, email) {
  if (!process.env.SMTP_USER) return;
  try {
    await transporter.sendMail({
      from:    `"MiddleClassMoney.in" <${process.env.SMTP_USER}>`,
      to:      email,
      subject: `Welcome to MiddleClassMoney.in, ${name}! 💰`,
      html: `
        <div style="font-family:sans-serif;max-width:480px;margin:0 auto">
          <div style="background:#1B6B45;padding:24px;border-radius:8px 8px 0 0">
            <h1 style="color:white;margin:0;font-size:22px">MCM | <span style="color:#C8860A">Middle Class Money</span></h1>
          </div>
          <div style="background:#F6FAF7;padding:28px;border-radius:0 0 8px 8px;border:1px solid #D6E8DC">
            <p>Hi ${name},</p>
            <p>Welcome to MiddleClassMoney.in — India's most complete financial calculator suite.</p>
            <p>Your free account gives you:</p>
            <ul>
              <li>✅ PDF download for all 23+ calculators</li>
              <li>✅ Year-by-year projections</li>
              <li>✅ Personalised financial reports</li>
            </ul>
            <a href="https://middleclassmoney.in" style="display:inline-block;background:#1B6B45;color:white;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;margin-top:8px">Start calculating →</a>
          </div>
        </div>`
    });
  } catch (e) { console.log('Email skipped:', e.message); }
}

// ── SLUG HELPER ──
function makeSlug(title) {
  return title.toLowerCase()
    .replace(/[^a-z0-9\s-]/g, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .trim();
}

// ── ROUTES ──

// Health check
app.get('/api/health', (req, res) => res.json({ status: 'ok', service: 'MCM API' }));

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
    sendWelcomeEmail(name, email);
    res.status(201).json({ token, user: { id: user._id, name: user.name, email: user.email, plan: user.plan } });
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
    res.json({ token, user: { id: user._id, name: user.name, email: user.email, plan: user.plan } });
  } catch (err) {
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

// ── GET CURRENT USER ──
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ user });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── RECORD DOWNLOAD ──
app.post('/api/downloads/record', requireAuth, async (req, res) => {
  try {
    const { calculator } = req.body;
    await Download.create({ userId: req.user.id, calculator });
    await User.findByIdAndUpdate(req.user.id, { $inc: { downloads: 1 } });
    res.json({ success: true });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── DOWNLOAD STATS ──
app.get('/api/downloads/stats', requireAuth, async (req, res) => {
  try {
    const downloads = await Download.find({ userId: req.user.id }).sort({ createdAt: -1 }).limit(20);
    res.json({ downloads });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── CONTACT FORM ──
app.post('/api/contact', async (req, res) => {
  try {
    const { name, email, message } = req.body;
    if (!name || !email || !message) return res.status(400).json({ error: 'All fields required' });
    await Contact.create({ name, email, message });
    if (process.env.SMTP_USER) {
      await transporter.sendMail({
        from: `"MCM Contact" <${process.env.SMTP_USER}>`,
        to:   process.env.SMTP_USER,
        subject: `MCM contact from ${name}`,
        text: `From: ${name} <${email}>\n\n${message}`
      });
    }
    res.json({ success: true });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ════════════════════════════════════════════
// ── BLOG ROUTES ──
// ════════════════════════════════════════════

// GET all published blogs (public)
app.get('/api/blogs', async (req, res) => {
  try {
    const { category, limit = 20, page = 1 } = req.query;
    const filter = { published: true };
    if (category) filter.category = category;
    const skip  = (parseInt(page) - 1) * parseInt(limit);
    const total = await Blog.countDocuments(filter);
    const blogs = await Blog.find(filter)
      .sort({ publishedAt: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .select('title slug excerpt category tags publishedAt readTime views coverImage');
    res.json({ blogs, total, page: parseInt(page), pages: Math.ceil(total / parseInt(limit)) });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// GET single blog by slug (public) — also increments view count
app.get('/api/blogs/:slug', async (req, res) => {
  try {
    const blog = await Blog.findOneAndUpdate(
      { slug: req.params.slug, published: true },
      { $inc: { views: 1 } },
      { new: true }
    );
    if (!blog) return res.status(404).json({ error: 'Post not found' });
    res.json({ blog });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── ADMIN: GET all blogs (including drafts) ──
app.get('/api/admin/blogs', requireAdmin, async (req, res) => {
  try {
    const blogs = await Blog.find().sort({ createdAt: -1 })
      .select('title slug category published publishedAt views createdAt readTime');
    res.json({ blogs });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── ADMIN: CREATE blog post ──
app.post('/api/admin/blogs', requireAdmin, async (req, res) => {
  try {
    const { title, excerpt, content, category, tags, coverImage, published, readTime } = req.body;
    if (!title || !excerpt || !content || !category) {
      return res.status(400).json({ error: 'Title, excerpt, content and category are required' });
    }
    let slug = makeSlug(title);
    // Ensure unique slug
    const existing = await Blog.findOne({ slug });
    if (existing) slug = slug + '-' + Date.now().toString().slice(-4);

    const blog = await Blog.create({
      title, slug, excerpt, content, category,
      tags: tags || [],
      coverImage: coverImage || '',
      readTime: readTime || Math.ceil(content.split(' ').length / 200),
      published: !!published,
      publishedAt: published ? new Date() : null,
    });
    res.status(201).json({ blog });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error' });
  }
});

// ── ADMIN: UPDATE blog post ──
app.put('/api/admin/blogs/:id', requireAdmin, async (req, res) => {
  try {
    const { title, excerpt, content, category, tags, coverImage, published, readTime } = req.body;
    const blog = await Blog.findById(req.params.id);
    if (!blog) return res.status(404).json({ error: 'Post not found' });

    if (title) { blog.title = title; blog.slug = makeSlug(title); }
    if (excerpt)     blog.excerpt     = excerpt;
    if (content)     blog.content     = content;
    if (category)    blog.category    = category;
    if (tags)        blog.tags        = tags;
    if (coverImage !== undefined) blog.coverImage = coverImage;
    if (readTime)    blog.readTime    = readTime;
    else if (content) blog.readTime   = Math.ceil(content.split(' ').length / 200);

    // Handle publish/unpublish
    if (published !== undefined) {
      if (published && !blog.published) blog.publishedAt = new Date();
      blog.published = published;
    }
    blog.updatedAt = new Date();
    await blog.save();
    res.json({ blog });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── ADMIN: DELETE blog post ──
app.delete('/api/admin/blogs/:id', requireAdmin, async (req, res) => {
  try {
    await Blog.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

// ── ADMIN: STATS ──
app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  try {
    const users       = await User.countDocuments();
    const downloads   = await Download.countDocuments();
    const totalBlogs  = await Blog.countDocuments();
    const pubBlogs    = await Blog.countDocuments({ published: true });
    const recent      = await User.find().sort({ joinedAt: -1 }).limit(10).select('name email joinedAt plan');
    const recentBlogs = await Blog.find().sort({ createdAt: -1 }).limit(5).select('title published views createdAt');
    res.json({ users, downloads, totalBlogs, pubBlogs, recent, recentBlogs });
  } catch { res.status(500).json({ error: 'Server error' }); }
});

app.listen(PORT, () => console.log(`🟢 MCM API running on port ${PORT}`));
