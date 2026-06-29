FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first (for better caching)
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir numpy==1.24.3
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir scikit-learn==1.8.0

# Install additional security packages
RUN pip install --no-cache-dir geoip2 user-agents

# Copy GeoIP database (explicitly copy the file)
COPY GeoLite2-City.mmdb .

# Copy all gateway code
COPY . .

# Create necessary directories
RUN mkdir -p logs models

# Expose gateway port
EXPOSE 8001

# Run the gateway
CMD ["python", "main.py"]