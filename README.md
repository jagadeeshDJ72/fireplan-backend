# FirePlan.in — Backend API

Node.js/Express backend for user auth and download tracking.
Deploy to Render (same account as XamTym).

## Deploy to Render

1. Push `fireplan-backend` folder to GitHub as a separate repo:
   ```
   cd fireplan-backend
   git init
   git add .
   git commit -m "FirePlan backend"
   git remote add origin https://github.com/YOUR_USERNAME/fireplan-backend.git
   git push -u origin main
   ```

2. Go to render.com → New → Web Service → Connect `fireplan-backend`
3. Settings:
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Plan:** Free
4. Add Environment Variables (Dashboard → Environment):

   | Key | Value |
   |-----|-------|
   | `MONGODB_URI` | Your MongoDB Atlas connection string |
   | `JWT_SECRET` | Any 64-char random string |
   | `SMTP_USER` | your-gmail@gmail.com |
   | `SMTP_PASS` | Gmail App Password (16 chars, from Google Account → Security → App Passwords) |
   | `ADMIN_KEY` | Any secret string for admin dashboard |

5. Copy the Render URL (e.g. `https://fireplan-api.onrender.com`)
6. Paste it in `fireplan/js/shared.js` at the `API_URL` line

## MongoDB Atlas (free tier)

1. Go to cloud.mongodb.com → Create free cluster
2. Add database user: username + password
3. Network Access → Allow from anywhere (0.0.0.0/0)
4. Connect → Drivers → copy connection string
5. Replace `<password>` in the string → paste as `MONGODB_URI` in Render

## API Endpoints

| Method | URL | Auth | Description |
|--------|-----|------|-------------|
| GET | /api/health | None | Health check |
| POST | /api/auth/signup | None | Register user |
| POST | /api/auth/login | None | Login user |
| GET | /api/auth/me | JWT | Get current user |
| POST | /api/downloads/record | JWT | Log a PDF download |
| GET | /api/downloads/stats | JWT | User's download history |
| POST | /api/contact | None | Contact form |
| GET | /api/admin/stats | Admin key | User + download counts |

## Admin panel (quick stats)

```
curl https://fireplan-api.onrender.com/api/admin/stats \
  -H "x-admin-key: YOUR_ADMIN_KEY"
```
