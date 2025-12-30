from fastapi import FastAPI, APIRouter, HTTPException
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict
from typing import List, Optional, Dict, Any
import uuid
from datetime import datetime, timezone
import requests
import ssl
import socket
from urllib.parse import urlparse
import re
from bs4 import BeautifulSoup
import json

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ==================== MODELS ====================

class SecurityHeaders(BaseModel):
    strict_transport_security: Optional[str] = None
    content_security_policy: Optional[str] = None
    x_frame_options: Optional[str] = None
    x_content_type_options: Optional[str] = None
    x_xss_protection: Optional[str] = None
    referrer_policy: Optional[str] = None
    permissions_policy: Optional[str] = None
    score: int = 0

class SSLInfo(BaseModel):
    valid: bool = False
    issuer: Optional[str] = None
    expires: Optional[str] = None
    version: Optional[str] = None
    cipher: Optional[str] = None

class Technology(BaseModel):
    name: str
    category: str
    version: Optional[str] = None

class Vulnerability(BaseModel):
    type: str
    severity: str  # low, medium, high, critical
    description: str
    recommendation: str

class PortInfo(BaseModel):
    port: int
    status: str
    service: Optional[str] = None

class ScanResults(BaseModel):
    security_headers: SecurityHeaders
    ssl_info: SSLInfo
    technologies: List[Technology] = []
    vulnerabilities: List[Vulnerability] = []
    open_ports: List[PortInfo] = []
    overall_score: int = 0
    risk_level: str = "unknown"  # low, medium, high, critical

class Scan(BaseModel):
    model_config = ConfigDict(extra="ignore")
    
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    url: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = "completed"  # pending, completed, failed
    results: Optional[ScanResults] = None
    error: Optional[str] = None

class ScanRequest(BaseModel):
    url: str

class Stats(BaseModel):
    total_scans: int
    avg_score: float
    vulnerabilities_found: int
    recent_scans: List[Scan] = []

# ==================== SCANNER FUNCTIONS ====================

def normalize_url(url: str) -> str:
    """Normalize URL to include scheme"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url

def analyze_security_headers(headers: Dict[str, str]) -> SecurityHeaders:
    """Analyze HTTP security headers"""
    security_headers = SecurityHeaders(
        strict_transport_security=headers.get('Strict-Transport-Security'),
        content_security_policy=headers.get('Content-Security-Policy'),
        x_frame_options=headers.get('X-Frame-Options'),
        x_content_type_options=headers.get('X-Content-Type-Options'),
        x_xss_protection=headers.get('X-XSS-Protection'),
        referrer_policy=headers.get('Referrer-Policy'),
        permissions_policy=headers.get('Permissions-Policy')
    )
    
    # Calculate score
    score = 0
    if security_headers.strict_transport_security:
        score += 20
    if security_headers.content_security_policy:
        score += 20
    if security_headers.x_frame_options:
        score += 15
    if security_headers.x_content_type_options:
        score += 15
    if security_headers.x_xss_protection:
        score += 10
    if security_headers.referrer_policy:
        score += 10
    if security_headers.permissions_policy:
        score += 10
    
    security_headers.score = score
    return security_headers

def check_ssl_certificate(url: str) -> SSLInfo:
    """Check SSL certificate information"""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        if parsed.scheme != 'https':
            return SSLInfo(valid=False)
        
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                
                return SSLInfo(
                    valid=True,
                    issuer=dict(x[0] for x in cert['issuer'])['organizationName'] if 'issuer' in cert else None,
                    expires=cert.get('notAfter'),
                    version=ssock.version(),
                    cipher=cipher[0] if cipher else None
                )
    except Exception as e:
        logger.warning(f"SSL check failed: {e}")
        return SSLInfo(valid=False)

def detect_technologies(response: requests.Response, soup: BeautifulSoup) -> List[Technology]:
    """Detect web technologies used"""
    technologies = []
    
    # Server detection
    server = response.headers.get('Server')
    if server:
        technologies.append(Technology(
            name=server.split('/')[0],
            category='Web Server',
            version=server.split('/')[1] if '/' in server else None
        ))
    
    # Framework detection from headers
    powered_by = response.headers.get('X-Powered-By')
    if powered_by:
        technologies.append(Technology(
            name=powered_by,
            category='Framework',
            version=None
        ))
    
    # CMS detection
    html = str(soup)
    if 'wp-content' in html or 'wordpress' in html.lower():
        technologies.append(Technology(
            name='WordPress',
            category='CMS',
            version=None
        ))
    elif 'drupal' in html.lower():
        technologies.append(Technology(
            name='Drupal',
            category='CMS',
            version=None
        ))
    elif 'joomla' in html.lower():
        technologies.append(Technology(
            name='Joomla',
            category='CMS',
            version=None
        ))
    
    # JavaScript frameworks
    scripts = soup.find_all('script', src=True)
    for script in scripts:
        src = script['src'].lower()
        if 'react' in src:
            technologies.append(Technology(name='React', category='JavaScript Framework', version=None))
        elif 'vue' in src:
            technologies.append(Technology(name='Vue.js', category='JavaScript Framework', version=None))
        elif 'angular' in src:
            technologies.append(Technology(name='Angular', category='JavaScript Framework', version=None))
        elif 'jquery' in src:
            match = re.search(r'jquery[.-]([\d.]+)', src)
            version = match.group(1) if match else None
            technologies.append(Technology(name='jQuery', category='JavaScript Library', version=version))
    
    return technologies

def check_vulnerabilities(url: str, response: requests.Response, headers: Dict[str, str], soup: BeautifulSoup) -> List[Vulnerability]:
    """Check for common vulnerabilities"""
    vulnerabilities = []
    
    # Missing security headers
    if not headers.get('Strict-Transport-Security'):
        vulnerabilities.append(Vulnerability(
            type='Missing HSTS Header',
            severity='medium',
            description='HTTP Strict Transport Security (HSTS) header is not set',
            recommendation='Add "Strict-Transport-Security: max-age=31536000; includeSubDomains" header'
        ))
    
    if not headers.get('Content-Security-Policy'):
        vulnerabilities.append(Vulnerability(
            type='Missing CSP Header',
            severity='medium',
            description='Content Security Policy (CSP) header is not set',
            recommendation='Implement a strong Content Security Policy to prevent XSS attacks'
        ))
    
    if not headers.get('X-Frame-Options'):
        vulnerabilities.append(Vulnerability(
            type='Missing X-Frame-Options',
            severity='medium',
            description='X-Frame-Options header is not set, site may be vulnerable to clickjacking',
            recommendation='Add "X-Frame-Options: DENY" or "SAMEORIGIN" header'
        ))
    
    if not headers.get('X-Content-Type-Options'):
        vulnerabilities.append(Vulnerability(
            type='Missing X-Content-Type-Options',
            severity='low',
            description='X-Content-Type-Options header is not set',
            recommendation='Add "X-Content-Type-Options: nosniff" header'
        ))
    
    # Check for forms without CSRF protection indicators
    forms = soup.find_all('form')
    if forms:
        has_csrf = False
        for form in forms:
            if form.find('input', attrs={'name': re.compile('csrf|token', re.I)}):
                has_csrf = True
                break
        
        if not has_csrf and len(forms) > 0:
            vulnerabilities.append(Vulnerability(
                type='Potential CSRF Vulnerability',
                severity='medium',
                description='Forms detected without visible CSRF tokens',
                recommendation='Implement CSRF protection tokens in all forms'
            ))
    
    # Check for HTTP usage
    parsed = urlparse(url)
    if parsed.scheme == 'http':
        vulnerabilities.append(Vulnerability(
            type='Insecure HTTP Protocol',
            severity='high',
            description='Website is using HTTP instead of HTTPS',
            recommendation='Implement HTTPS with a valid SSL/TLS certificate'
        ))
    
    # Check for old jQuery versions (example)
    scripts = soup.find_all('script', src=True)
    for script in scripts:
        src = script['src']
        jquery_match = re.search(r'jquery[.-]([\d.]+)', src.lower())
        if jquery_match:
            version = jquery_match.group(1)
            major_version = int(version.split('.')[0])
            if major_version < 3:
                vulnerabilities.append(Vulnerability(
                    type='Outdated jQuery Version',
                    severity='medium',
                    description=f'Using jQuery version {version} which may have known vulnerabilities',
                    recommendation='Update to the latest jQuery version (3.x or higher)'
                ))
    
    # Check for exposed sensitive paths
    sensitive_paths = ['.git', '.env', 'config.php', 'wp-config.php', '.htaccess']
    for path in sensitive_paths:
        try:
            test_url = f"{url.rstrip('/')}/{path}"
            test_response = requests.head(test_url, timeout=3, allow_redirects=False)
            if test_response.status_code == 200:
                vulnerabilities.append(Vulnerability(
                    type='Exposed Sensitive File',
                    severity='high',
                    description=f'Sensitive file "{path}" is publicly accessible',
                    recommendation=f'Block access to {path} in your web server configuration'
                ))
        except:
            pass
    
    return vulnerabilities

def scan_common_ports(hostname: str) -> List[PortInfo]:
    """Scan common ports"""
    common_ports = {
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        443: 'HTTPS',
        3306: 'MySQL',
        5432: 'PostgreSQL',
        6379: 'Redis',
        8080: 'HTTP-Alt',
        8443: 'HTTPS-Alt'
    }
    
    open_ports = []
    
    for port, service in common_ports.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((hostname, port))
            sock.close()
            
            if result == 0:
                open_ports.append(PortInfo(
                    port=port,
                    status='open',
                    service=service
                ))
        except:
            pass
    
    return open_ports

def calculate_overall_score(results: ScanResults) -> tuple[int, str]:
    """Calculate overall security score and risk level"""
    score = results.security_headers.score
    
    # SSL bonus
    if results.ssl_info.valid:
        score += 20
    
    # Deduct points for vulnerabilities
    for vuln in results.vulnerabilities:
        if vuln.severity == 'critical':
            score -= 20
        elif vuln.severity == 'high':
            score -= 15
        elif vuln.severity == 'medium':
            score -= 10
        elif vuln.severity == 'low':
            score -= 5
    
    # Ensure score is between 0 and 100
    score = max(0, min(100, score))
    
    # Determine risk level
    if score >= 80:
        risk_level = 'low'
    elif score >= 60:
        risk_level = 'medium'
    elif score >= 40:
        risk_level = 'high'
    else:
        risk_level = 'critical'
    
    return score, risk_level

def perform_security_scan(url: str) -> ScanResults:
    """Perform a comprehensive security scan"""
    url = normalize_url(url)
    parsed = urlparse(url)
    hostname = parsed.hostname
    
    # Make HTTP request
    response = requests.get(url, timeout=10, allow_redirects=True, verify=False)
    headers = dict(response.headers)
    soup = BeautifulSoup(response.content, 'html.parser')
    
    # Perform all checks
    security_headers = analyze_security_headers(headers)
    ssl_info = check_ssl_certificate(url)
    technologies = detect_technologies(response, soup)
    vulnerabilities = check_vulnerabilities(url, response, headers, soup)
    open_ports = scan_common_ports(hostname)
    
    results = ScanResults(
        security_headers=security_headers,
        ssl_info=ssl_info,
        technologies=technologies,
        vulnerabilities=vulnerabilities,
        open_ports=open_ports
    )
    
    # Calculate overall score
    score, risk_level = calculate_overall_score(results)
    results.overall_score = score
    results.risk_level = risk_level
    
    return results

# ==================== API ROUTES ====================

@api_router.get("/")
async def root():
    return {"message": "Security Scanner API v1.0"}

@api_router.post("/scan", response_model=Scan)
async def create_scan(request: ScanRequest):
    """Create and execute a new security scan"""
    try:
        # Perform the scan
        results = perform_security_scan(request.url)
        
        # Create scan object
        scan = Scan(
            url=request.url,
            status='completed',
            results=results
        )
        
        # Save to database
        doc = scan.model_dump()
        doc['timestamp'] = doc['timestamp'].isoformat()
        await db.scans.insert_one(doc)
        
        return scan
        
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        # Save failed scan
        scan = Scan(
            url=request.url,
            status='failed',
            error=str(e)
        )
        doc = scan.model_dump()
        doc['timestamp'] = doc['timestamp'].isoformat()
        await db.scans.insert_one(doc)
        
        raise HTTPException(status_code=400, detail=str(e))

@api_router.get("/scans", response_model=List[Scan])
async def get_scans(limit: int = 50):
    """Get scan history"""
    scans = await db.scans.find({}, {"_id": 0}).sort('timestamp', -1).limit(limit).to_list(limit)
    
    # Convert ISO string timestamps back to datetime objects
    for scan in scans:
        if isinstance(scan['timestamp'], str):
            scan['timestamp'] = datetime.fromisoformat(scan['timestamp'])
    
    return scans

@api_router.get("/scan/{scan_id}", response_model=Scan)
async def get_scan(scan_id: str):
    """Get details of a specific scan"""
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    if isinstance(scan['timestamp'], str):
        scan['timestamp'] = datetime.fromisoformat(scan['timestamp'])
    
    return scan

@api_router.delete("/scan/{scan_id}")
async def delete_scan(scan_id: str):
    """Delete a specific scan"""
    result = await db.scans.delete_one({"id": scan_id})
    
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return {"message": "Scan deleted successfully"}

@api_router.get("/stats", response_model=Stats)
async def get_stats():
    """Get statistics"""
    # Get total scans
    total_scans = await db.scans.count_documents({})
    
    # Get all completed scans
    completed_scans = await db.scans.find(
        {"status": "completed", "results": {"$exists": True}},
        {"_id": 0}
    ).to_list(1000)
    
    # Calculate average score
    scores = [scan['results']['overall_score'] for scan in completed_scans if 'results' in scan and scan['results']]
    avg_score = sum(scores) / len(scores) if scores else 0
    
    # Count total vulnerabilities
    vulnerabilities_found = sum(
        len(scan['results']['vulnerabilities'])
        for scan in completed_scans
        if 'results' in scan and scan['results'] and 'vulnerabilities' in scan['results']
    )
    
    # Get recent scans
    recent_scans_data = await db.scans.find({}, {"_id": 0}).sort('timestamp', -1).limit(5).to_list(5)
    
    # Convert timestamps
    for scan in recent_scans_data:
        if isinstance(scan['timestamp'], str):
            scan['timestamp'] = datetime.fromisoformat(scan['timestamp'])
    
    recent_scans = [Scan(**scan) for scan in recent_scans_data]
    
    return Stats(
        total_scans=total_scans,
        avg_score=round(avg_score, 1),
        vulnerabilities_found=vulnerabilities_found,
        recent_scans=recent_scans
    )

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()