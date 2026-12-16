# 🛡️ PhishGuard
### AI-Assisted Phishing Detection Web Application

PhishGuard is a cybersecurity web application designed to help users identify potential phishing threats through URL analysis, email analysis, and AI-assisted security explanations.

The platform also provides an interactive Learning Center to improve users' understanding of phishing attacks and cybersecurity awareness.

## 🎯 Problem Statement

Phishing attacks are a common cybersecurity threat. Many users struggle to identify suspicious URLs and fraudulent emails.

PhishGuard aims to simplify phishing detection by providing accessible analysis tools and cybersecurity learning resources.

## ✨ Key Features

- **User Authentication:** Registration, login, email OTP verification and password recovery.
- **URL Analyzer:** Analyzes URLs for suspicious patterns and assigns a risk score.
- **Email Analyzer:** Examines email content and identifies potential phishing indicators.
- **AI Analysis:** Provides explanations of security analysis results.
- **Learning Center:** Includes 30 cybersecurity learning modules.
- **Interactive Quizzes:** Individual quizzes to test knowledge after completing lessons.
- **Dashboard:** Displays user activity and learning progress.

## 🛠️ Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Security | Flask-WTF |
| Email Service | SMTP |
| Environment Configuration | Python-dotenv |

## 📂 Project Structure

```text
PhishGaurd/
│
├── app.py
├── learning_system.py
├── requirements.txt
├── .gitignore
│
├── scanner/
│   ├── url_analyzer.py
│   ├── email_analyzer.py
│   └── ai_analyzer.py
│
├── templates/
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   └── ...
│
└── static/
    ├── css/
    ├── js/
    └── images/
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/tejaswinigatta/PhishGaurd.git
```

### 2. Navigate to the project directory

```bash
cd PhishGaurd
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows:

```bash
venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Configure environment variables

Create a `.env` file and configure the required application settings, including:

- SECRET_KEY
- SMTP_EMAIL
- SMTP_APP_PASSWORD

Use your own credentials and keep this file private.

### 7. Run the application

```bash
python app.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

## 🎓 Learning Center

PhishGuard includes 30 learning modules covering phishing fundamentals and cybersecurity awareness, with individual quizzes to evaluate learning progress.

## 🚀 Future Enhancements

- Improve phishing detection accuracy.
- Integrate additional threat intelligence sources.
- Enhance URL and email analysis.
- Expand cybersecurity learning resources.
- Improve reporting and analytics.

## 👩‍💻 Developer

**Gatta Tejaswini**

B.Tech – Cyber Security

Interested in Cybersecurity, Web Application Security and Penetration Testing.

## 📌 Project

PhishGuard – Academic Cybersecurity Project

---

**Disclaimer:** PhishGuard is an educational cybersecurity project. Its analysis results are indicative and should not be treated as a guarantee that a URL or email is safe.