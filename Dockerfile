FROM python:3.12-slim

# System dependencies for CloakBrowser (Chromium), Xvfb (virtual display), and OpenCV
RUN apt-get update && apt-get install -y --no-install-recommends \
    libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 \
    libdbus-1-3 libdrm2 libxkbcommon0 libatspi2.0-0 libxcomposite1 \
    libxdamage1 libxfixes3 libxrandr2 libgbm1 libpango-1.0-0 \
    libcairo2 libasound2 libx11-xcb1 libfontconfig1 libx11-6 \
    libxcb1 libxext6 libxshmfence1 libglib2.0-0 libgtk-3-0 \
    libpangocairo-1.0-0 libcairo-gobject2 libgdk-pixbuf-2.0-0 \
    libxss1 libxtst6 libgl1 \
    fonts-liberation fonts-noto-color-emoji \
    xvfb xauth curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first for better layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY . .

ENV PYTHONUNBUFFERED=1 \
    DISPLAY=:99 \
    CLOAKBROWSER_CACHE_DIR=/root/.cloakbrowser \
    TURNSTILE_HEADLESS=0 \
    RECAPTCHA_HEADLESS=0 \
    HCAPTCHA_HEADLESS=0

EXPOSE 8877

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8877}/health" || exit 1

# Start Xvfb in the background (avoids xvfb-run hangs in container runtimes) and exec server as PID 1
CMD ["sh", "-c", "rm -f /tmp/.X99-lock && (ulimit -n 65536 2>/dev/null || true; Xvfb :99 -screen 0 1920x1080x24 -nolisten tcp -ac) & exec python3 -u server.py"]
