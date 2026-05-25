# 🚀 FREE DEPLOYMENT GUIDE (3 Hours)

## **Option 1: Render.com (RECOMMENDED - Easiest & Fastest)**

### Step 1: Push to GitHub (10 min)
```bash
cd /home/Rengoku/Downloads/Infosec_project/Info_sec_controls

# Initialize git if not done
git init
git add .
git commit -m "Initial commit: InfoSec Controls"
git branch -M main

# Create a NEW EMPTY repository on github.com first, then:
git remote add origin https://github.com/YOUR_USERNAME/infosec-controls.git
git push -u origin main
```

### Step 2: Create Render Account & Deploy (5 min)
1. Go to **https://render.com** → Sign up with GitHub
2. Click **"New +"** → **"Web Service"**
3. Connect your `infosec-controls` repository
4. Fill in:
   - **Name:** `infosec-controls`
   - **Environment:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn -w 4 -b 0.0.0.0:$PORT app:app`

### Step 3: Set Environment Variables (5 min)
In Render dashboard, go to **Environment**:
```
FLASK_ENV = production
SECRET_KEY = [Render generates this automatically]
JWT_SECRET_KEY = [Render generates this automatically]
JWT_ACCESS_TOKEN_EXPIRES_HOURS = 1
JWT_REFRESH_TOKEN_EXPIRES_DAYS = 7
PYTHONUNBUFFERED = 1
```

### Step 4: Deploy & Test (5 min)
- Click **"Deploy"**
- Wait for build to complete (3-5 min)
- Visit your URL: `https://infosec-controls.onrender.com`

**✅ DONE! Your app is live.**

---

## **Option 2: Railway.app (Alternative - Also Easy)**

1. Go to **https://railway.app** → Sign up with GitHub
2. Click **"New Project"** → **"Deploy from GitHub repo"**
3. Select your repository
4. Railway auto-detects Flask and deploys automatically
5. Set environment variables in dashboard
6. Get your live URL

---

## **Option 3: Heroku Alternative (PythonAnywhere)**

1. Go to **https://www.pythonanywhere.com** → Free account
2. Click **"Web"** → Create new web app
3. Choose Flask + Python 3
4. Upload files via GitHub or manual upload
5. Configure database URL

---

## **Database Setup (Optional)**

### For SQLite (Free, No Setup):
- Currently configured in `config.py`
- Works out of box
- Data stored in `instance/app.db`

### For PostgreSQL (Free on Render):
1. In Render dashboard, click **"New"** → **"PostgreSQL"**
2. Create database (free tier available)
3. Copy connection string to `DATABASE_URL` env var

---

## **Custom Domain (Optional)**
1. In Render/Railway settings → **"Custom Domains"**
2. Add your domain (e.g., `myapp.com`)
3. Follow DNS setup instructions

---

## **Production Checklist**

- [x] `.gitignore` configured
- [x] `Procfile` created
- [x] `runtime.txt` specified
- [x] Environment variables set
- [x] GitHub repo linked
- [x] Deploy button clicked

---

## **3-Hour Timeline:**
- **0:00-0:15** → GitHub setup & push
- **0:15-0:25** → Create Render account & link repo
- **0:25-0:30** → Set environment variables
- **0:30-0:35** → Deploy & watch build
- **0:35-3:00** → App is live! Test features, customize domain if needed

---

## **Troubleshooting**

### App won't start?
Check logs in Render dashboard → scroll to error message

### Database errors?
Ensure `instance/` directory exists, or use PostgreSQL via `DATABASE_URL`

### Need to update code?
Push to GitHub → Render auto-deploys in 2-3 minutes

### Static files not loading?
Add to `app.py` after app initialization:
```python
@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-cache'
    return response
```

---

## **Key Free Limits**
- **Render:** Free tier spins down after 15 min of inactivity (wakes on request)
- **Railway:** $5/month free credit
- **PythonAnywhere:** Limited to 100MB disk, 1 web app

All are sufficient for development/testing! Upgrade anytime traffic increases.
