require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const mongoose   = require('mongoose');
const rateLimit  = require('express-rate-limit');
const nodemailer = require('nodemailer');
const { OAuth2Client } = require('google-auth-library');

const app  = express();
const PORT = process.env.PORT || 3001;
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

// ── MIDDLEWARE ──
app.use(helmet());
app.use(cors({
  origin: [
    'https://middleclassmoney.in',
    'https://www.middleclassmoney.in',
    'http://localhost:3000',
    'http://127.0.0.1:5500',
    'http://localhost:5500',
  ],
  credentials: true
}));
app.use(express.json({ limit: '50kb' }));

const authLimiter    = rateLimit({ windowMs:15*60*1000, max:20,  message:{error:'Too many attempts'} });
const generalLimiter = rateLimit({ windowMs:15*60*1000, max:200 });
const adminLimiter   = rateLimit({ windowMs:15*60*1000, max:50  });
app.use('/api/', generalLimiter);
app.use('/api/auth/', authLimiter);
app.use('/api/admin/', adminLimiter);

// ── MONGODB ──
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('✅ MongoDB connected'))
  .catch(err => console.error('❌ MongoDB:', err.message));

// ── SCHEMAS ──
const userSchema = new mongoose.Schema({
  name:       { type:String, required:true, trim:true },
  email:      { type:String, required:true, unique:true, lowercase:true },
  googleId:   { type:String, unique:true, sparse:true },
  picture:    { type:String, default:'' },
  plan:       { type:String, enum:['free','pro'], default:'free' },
  downloads:  { type:Number, default:0 },
  joinedAt:   { type:Date, default:Date.now },
  lastLogin:  { type:Date },
});
const User = mongoose.model('User', userSchema);

const downloadSchema = new mongoose.Schema({
  userId:     { type:mongoose.Schema.Types.ObjectId, ref:'User' },
  calculator: String,
  createdAt:  { type:Date, default:Date.now }
});
const Download = mongoose.model('Download', downloadSchema);

const contactSchema = new mongoose.Schema({
  name:String, email:String, message:String,
  createdAt:{ type:Date, default:Date.now }
});
const Contact = mongoose.model('Contact', contactSchema);

const blogSchema = new mongoose.Schema({
  title:       { type:String, required:true, trim:true },
  slug:        { type:String, required:true, unique:true, lowercase:true },
  excerpt:     { type:String, required:true, maxlength:300 },
  content:     { type:String, required:true },
  category:    { type:String, required:true },
  tags:        [String],
  coverImage:  { type:String, default:'' },
  published:   { type:Boolean, default:false },
  publishedAt: { type:Date },
  createdAt:   { type:Date, default:Date.now },
  updatedAt:   { type:Date, default:Date.now },
  views:       { type:Number, default:0 },
  readTime:    { type:Number, default:5 },
});
const Blog = mongoose.model('Blog', blogSchema);

// Page schema for admin-created pages
const pageSchema = new mongoose.Schema({
  title:     { type:String, required:true },
  slug:      { type:String, required:true, unique:true },
  content:   { type:String, required:true },
  metaDesc:  { type:String, default:'' },
  published: { type:Boolean, default:false },
  createdAt: { type:Date, default:Date.now },
  updatedAt: { type:Date, default:Date.now },
});
const Page = mongoose.model('Page', pageSchema);

const bookSchema = new mongoose.Schema({
  title:        { type:String, required:true, trim:true },
  author:       { type:String, required:true, trim:true },
  coverImage:   { type:String, required:true },
  amazonLink:   { type:String, default:'' },
  flipkartLink: { type:String, default:'' },
  category:     { type:String, default:'Personal Finance' },
  displayOrder: { type:Number, default:0 },
  createdAt:    { type:Date, default:Date.now },
});
const Book = mongoose.model('Book', bookSchema);

// ── HELPERS ──
const JWT_SECRET = process.env.JWT_SECRET || 'mcm-dev-secret';
const ADMIN_KEY  = process.env.ADMIN_KEY  || 'admin-dev-key';
const signToken  = (id) => jwt.sign({ id }, JWT_SECRET, { expiresIn:'30d' });

const requireAuth = (req, res, next) => {
  try {
    const token = req.headers.authorization?.replace('Bearer ','');
    if (!token) return res.status(401).json({ error:'No token' });
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { res.status(401).json({ error:'Invalid token' }); }
};

const requireAdmin = (req, res, next) => {
  if (req.headers['x-admin-key'] !== ADMIN_KEY)
    return res.status(403).json({ error:'Forbidden' });
  next();
};

function makeSlug(title) {
  return title.toLowerCase()
    .replace(/[^a-z0-9\s-]/g,'')
    .replace(/\s+/g,'-')
    .replace(/-+/g,'-').trim();
}

// ── ROUTES ──
app.get('/api/health', (req,res) => res.json({ status:'ok', service:'MCM API' }));

// ── GOOGLE AUTH ──
app.post('/api/auth/google', async (req, res) => {
  try {
    const { idToken } = req.body;
    if (!idToken) return res.status(400).json({ error:'No token provided' });

    // Verify with Google
    const ticket = await googleClient.verifyIdToken({
      idToken,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload();
    const { sub: googleId, email, name, picture } = payload;

    if (!email) return res.status(400).json({ error:'No email from Google' });

    // Find or create user
    let user = await User.findOne({ $or: [{ googleId }, { email }] });
    if (!user) {
      user = await User.create({ name, email, googleId, picture: picture||'' });
    } else {
      // Update googleId and picture if missing
      if (!user.googleId) user.googleId = googleId;
      if (picture) user.picture = picture;
      user.lastLogin = new Date();
      await user.save();
    }

    const token = signToken(user._id);
    res.json({
      token,
      user: {
        id:      user._id,
        name:    user.name,
        email:   user.email,
        picture: user.picture,
        plan:    user.plan,
      }
    });
  } catch (err) {
    console.error('Google auth error:', err.message);
    res.status(401).json({ error:'Google verification failed. Try again.' });
  }
});

// ── GET CURRENT USER ──
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    if (!user) return res.status(404).json({ error:'Not found' });
    res.json({ user });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ── RECORD DOWNLOAD ──
app.post('/api/downloads/record', requireAuth, async (req, res) => {
  try {
    const { calculator } = req.body;
    await Download.create({ userId:req.user.id, calculator });
    await User.findByIdAndUpdate(req.user.id, { $inc:{ downloads:1 } });
    res.json({ success:true });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ── CONTACT ──
app.post('/api/contact', async (req, res) => {
  try {
    const { name, email, message } = req.body;
    if (!name||!email||!message) return res.status(400).json({ error:'All fields required' });
    await Contact.create({ name, email, message });
    res.json({ success:true });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ════════════════════════════════════
// ── BLOG ROUTES (PUBLIC) ──
// ════════════════════════════════════
app.get('/api/blogs', async (req, res) => {
  try {
    const { category, limit=10, page=1 } = req.query;
    const filter = { published:true };
    if (category) filter.category = category;
    const skip  = (parseInt(page)-1)*parseInt(limit);
    const total = await Blog.countDocuments(filter);
    const blogs = await Blog.find(filter)
      .sort({ publishedAt:-1 }).skip(skip).limit(parseInt(limit))
      .select('title slug excerpt category tags coverImage publishedAt readTime views');
    res.json({ blogs, total, page:parseInt(page), pages:Math.ceil(total/parseInt(limit)) });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.get('/api/blogs/:slug', async (req, res) => {
  try {
    const blog = await Blog.findOneAndUpdate(
      { slug:req.params.slug, published:true },
      { $inc:{ views:1 } }, { new:true }
    );
    if (!blog) return res.status(404).json({ error:'Not found' });
    res.json({ blog });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ── PAGES (PUBLIC) ──
app.get('/api/pages/:slug', async (req, res) => {
  try {
    const page = await Page.findOne({ slug:req.params.slug, published:true });
    if (!page) return res.status(404).json({ error:'Not found' });
    res.json({ page });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ════════════════════════════════════
// ── ADMIN ROUTES ──
// ════════════════════════════════════

// Dashboard stats
app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  try {
    const [users, downloads, totalBlogs, pubBlogs, totalPages, pubPages,
           recentUsers, recentBlogs, topBlogs] = await Promise.all([
      User.countDocuments(),
      Download.countDocuments(),
      Blog.countDocuments(),
      Blog.countDocuments({ published:true }),
      Page.countDocuments(),
      Page.countDocuments({ published:true }),
      User.find().sort({ joinedAt:-1 }).limit(10).select('name email picture joinedAt plan'),
      Blog.find().sort({ createdAt:-1 }).limit(5).select('title published views createdAt'),
      Blog.find({ published:true }).sort({ views:-1 }).limit(5).select('title views publishedAt'),
    ]);
    res.json({ users, downloads, totalBlogs, pubBlogs, totalPages, pubPages,
               recentUsers, recentBlogs, topBlogs });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ── ADMIN BLOGS ──
app.get('/api/admin/blogs', requireAdmin, async (req, res) => {
  try {
    const blogs = await Blog.find().sort({ createdAt:-1 })
      .select('title slug category published publishedAt views createdAt readTime');
    res.json({ blogs });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.post('/api/admin/blogs', requireAdmin, async (req, res) => {
  try {
    const { title, excerpt, content, category, tags, published, readTime } = req.body;
    if (!title||!excerpt||!content||!category)
      return res.status(400).json({ error:'Title, excerpt, content, category required' });
    let slug = makeSlug(title);
    if (await Blog.findOne({ slug })) slug += '-' + Date.now().toString().slice(-4);
    const { coverImage } = req.body;
    const blog = await Blog.create({
      title, slug, excerpt, content, category,
      coverImage: coverImage||'',
      tags: tags||[],
      readTime: readTime || Math.ceil(content.replace(/<[^>]+>/g,'').split(' ').length/200),
      published: !!published,
      publishedAt: published ? new Date() : null,
    });
    res.status(201).json({ blog });
  } catch(err) { console.error(err); res.status(500).json({ error:'Server error' }); }
});

app.put('/api/admin/blogs/:id', requireAdmin, async (req, res) => {
  try {
    const blog = await Blog.findById(req.params.id);
    if (!blog) return res.status(404).json({ error:'Not found' });
    const { title,excerpt,content,category,tags,published,readTime } = req.body;
    if (title)    { blog.title=title; blog.slug=makeSlug(title); }
    if (excerpt)  blog.excerpt  = excerpt;
    if (content)  blog.content  = content;
    if (category) blog.category = category;
    if (tags)     blog.tags     = tags;
    if (req.body.coverImage !== undefined) blog.coverImage = req.body.coverImage;
    if (readTime) blog.readTime = readTime;
    else if (content) blog.readTime = Math.ceil(content.replace(/<[^>]+>/g,'').split(' ').length/200);
    if (published !== undefined) {
      if (published && !blog.published) blog.publishedAt = new Date();
      blog.published = published;
    }
    blog.updatedAt = new Date();
    await blog.save();
    res.json({ blog });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.delete('/api/admin/blogs/:id', requireAdmin, async (req, res) => {
  try {
    await Blog.findByIdAndDelete(req.params.id);
    res.json({ success:true });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ── ADMIN PAGES ──
app.get('/api/admin/pages', requireAdmin, async (req, res) => {
  try {
    const pages = await Page.find().sort({ createdAt:-1 });
    res.json({ pages });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.post('/api/admin/pages', requireAdmin, async (req, res) => {
  try {
    const { title, content, metaDesc, published } = req.body;
    if (!title||!content) return res.status(400).json({ error:'Title and content required' });
    let slug = makeSlug(title);
    if (await Page.findOne({ slug })) slug += '-' + Date.now().toString().slice(-4);
    const page = await Page.create({ title, slug, content, metaDesc:metaDesc||'', published:!!published });
    res.status(201).json({ page });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.put('/api/admin/pages/:id', requireAdmin, async (req, res) => {
  try {
    const page = await Page.findById(req.params.id);
    if (!page) return res.status(404).json({ error:'Not found' });
    const { title,content,metaDesc,published } = req.body;
    if (title)   { page.title=title; page.slug=makeSlug(title); }
    if (content)  page.content  = content;
    if (metaDesc !== undefined) page.metaDesc = metaDesc;
    if (published !== undefined) page.published = published;
    page.updatedAt = new Date();
    await page.save();
    res.json({ page });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.delete('/api/admin/pages/:id', requireAdmin, async (req, res) => {
  try {
    await Page.findByIdAndDelete(req.params.id);
    res.json({ success:true });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ── ADMIN USERS ──
app.get('/api/admin/users', requireAdmin, async (req, res) => {
  try {
    const users = await User.find().sort({ joinedAt:-1 }).select('-password');
    res.json({ users });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// ════════════════════════════════════
// ── BOOKS ROUTES ──
// ════════════════════════════════════

// GET all books — public, used by frontend books page
app.get('/api/books', async (req, res) => {
  try {
    const books = await Book.find().sort({ displayOrder:1, createdAt:-1 });
    res.json({ books });
  } catch { res.status(500).json({ error:'Server error' }); }
});

// POST add a book — admin only
app.post('/api/admin/books', requireAdmin, async (req, res) => {
  try {
    const { title, author, coverImage, amazonLink, flipkartLink, category, displayOrder } = req.body;
    if (!title || !author || !coverImage)
      return res.status(400).json({ error:'Title, author, and cover image required' });
    const book = await Book.create({ title, author, coverImage, amazonLink:amazonLink||'', flipkartLink:flipkartLink||'', category:category||'Personal Finance', displayOrder:displayOrder||0 });
    res.status(201).json({ book });
  } catch(err) { console.error(err); res.status(500).json({ error:'Server error' }); }
});

// DELETE a book — admin only
app.delete('/api/admin/books/:id', requireAdmin, async (req, res) => {
  try {
    await Book.findByIdAndDelete(req.params.id);
    res.json({ success:true });
  } catch { res.status(500).json({ error:'Server error' }); }
});

app.listen(PORT, () => console.log(`🟢 MCM API on port ${PORT}`));
