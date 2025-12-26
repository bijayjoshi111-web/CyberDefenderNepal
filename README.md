# CyberDefender Nepal

AI-powered cybersecurity monitoring and threat detection system designed for government networks in Nepal.

## Features

### Phase 1: Core Monitoring & Threat Detection

#### Network Monitoring Module
- Real-time network traffic analysis
- Port scanning and host discovery
- Unusual traffic detection
- DDoS pattern recognition
- Data exfiltration detection
- Lateral movement detection

#### Endpoint Security Module
- System health monitoring
- Process monitoring and suspicious process detection
- Malware signature scanning
- Persistence mechanism detection
- Security status assessment (AV, firewall, encryption)

#### Email Security & Anti-Phishing
- Email header analysis
- Phishing detection with ML scoring
- Malicious attachment scanning
- URL analysis and reputation checking
- SPF/DKIM/DMARC verification

#### Threat Intelligence & Logging
- Integration with multiple threat feeds
- IOC (Indicators of Compromise) management
- Centralized security event logging
- Alert management and escalation

### Phase 2: Advanced Modules

#### Vulnerability Scanning & Patch Management
- Software inventory management
- CVE vulnerability detection
- Configuration security scanning
- Patch recommendations

#### AI-powered Anomaly Detection
- Machine learning-based network anomaly detection
- User behavior analytics (UEBA)
- Baseline profiling
- MITRE ATT&CK mapping

#### Dashboard & Reporting
- Real-time security dashboard
- Executive summary reports
- Trend analysis
- Role-based access control

### Phase 3: Advanced Features

#### Predictive Threat Analytics
- ML-based threat prediction
- Risk forecasting
- Trend analysis

#### Auto-Response System
- Automated incident response
- IP blocking
- Process termination
- User account management
- Approval workflows

## Technology Stack

### Backend
- **Framework**: FastAPI (Python 3.11+)
- **Database**: PostgreSQL with SQLAlchemy
- **Cache**: Redis
- **ML/AI**: scikit-learn, TensorFlow
- **Network**: Scapy, python-nmap

### Frontend
- **Framework**: React 18 with TypeScript
- **UI**: Tailwind CSS
- **Charts**: Recharts
- **State**: TanStack Query

## Installation

### Prerequisites
- Python 3.11+
- Node.js 20+
- PostgreSQL 15+
- Redis 7+
- Docker (optional)

### Quick Start with Docker

```bash
# Clone the repository
cd CyberDefenderNepal

# Copy environment file
cp .env.example .env

# Start all services
docker-compose up -d
```

Access the dashboard at http://localhost:3000

### Manual Installation

#### Backend Setup
```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or
.\venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt

# Run the server
uvicorn main:app --reload
```

#### Frontend Setup
```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm run dev
```

## API Documentation

Once the backend is running, access:
- Swagger UI: http://localhost:8000/api/docs
- ReDoc: http://localhost:8000/api/redoc

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| DATABASE_URL | PostgreSQL connection string | postgresql+asyncpg://... |
| REDIS_URL | Redis connection string | redis://localhost:6379/0 |
| SECRET_KEY | Application secret key | (required) |
| JWT_SECRET_KEY | JWT signing key | (required) |
| MONITORED_NETWORKS | Networks to monitor (CIDR) | 192.168.0.0/24 |
| NVD_API_KEY | NVD API key for CVE data | (optional) |

## Architecture

```
CyberDefenderNepal/
├── backend/
│   ├── api/              # API routes
│   ├── config/           # Configuration
│   ├── core/             # Core functionality (auto-response)
│   ├── database/         # Database models
│   └── modules/
│       ├── network/      # Network monitoring
│       ├── endpoint/     # Endpoint security
│       ├── email/        # Email security
│       ├── threat_intel/ # Threat intelligence
│       ├── vulnerability/# Vulnerability scanning
│       └── ai_detection/ # AI/ML detection
├── frontend/
│   └── src/
│       ├── components/   # React components
│       ├── pages/        # Page components
│       ├── services/     # API services
│       └── styles/       # CSS styles
└── data/
    ├── logs/             # Security logs
    ├── threat_feeds/     # Threat feed cache
    └── models/           # ML model files
```

## Security Considerations

- All API endpoints require authentication
- Role-based access control (Admin, Analyst, Viewer)
- Encrypted communication (HTTPS)
- Audit logging for all actions
- Regular security updates

## Compliance

Designed to align with:
- Nepal's Cybersecurity Policy
- NIST Cybersecurity Framework
- ISO 27001 guidelines
- CIS Controls

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

This project is proprietary software developed for the Government of Nepal.

## Support

For support and inquiries, contact the Cybersecurity Division.
