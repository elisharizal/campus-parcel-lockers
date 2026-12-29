# Campus Parcel Lockers — Cryptography Demonstration

An interactive educational parcel-locker simulation using Python's standard library and a browser interface. Demonstrates Diffie–Hellman key exchange, SHA-256, textbook RSA signatures, an XOR-based encrypted packet, OTP verification, and a ciphertext-tampering demonstration.

**Educational demo only.** The cryptographic parameters and algorithms are deliberately insecure and must **not** be used for real parcel lockers or real authentication. OTPs are displayed in the webpage, not sent by SMS. The app keeps one OTP in memory for the entire server, so visitors share the same demo state. Do not use real passwords or sensitive data.

## Run on your computer

Install Python 3.10 or newer, then run:

```bash
python smart_locker_web.py
```

Open `http://127.0.0.1:8000/`. No third-party Python packages are required.

## Deploy on Render

1. Push all files in this repository to GitHub.
2. Visit [Render Dashboard](https://dashboard.render.com/) and sign in.
3. Select **New → Web Service** and connect your GitHub repository `campus-parcel-lockers`.
4. Choose **Python** runtime and the **Free** instance type if offered.
5. Set **Build Command** to `echo No dependencies to install`.
6. Set **Start Command** to `python smart_locker_web.py`.
7. Click **Deploy Web Service** and wait for a successful deploy.
8. Open the `https://...onrender.com` URL provided by Render.

Alternatively, Render can read `render.yaml` as a Blueprint. In the Render Dashboard select **New → Blueprint**, connect this repo, review the settings, and deploy.

**Note:** Free plan availability, limits, and sleep behavior can change. Follow the current options shown in Render's dashboard. The Render deployment uses the `PORT` environment variable automatically. Locally, the app binds to `127.0.0.1:8000` and opens a browser.
