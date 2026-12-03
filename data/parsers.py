import re
import ipaddress
from datetime import datetime , timezone 

YEAR = 2026

ACCEPTED = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+"        
    r"(?P<day>\d{1,2})\s+"               
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"     
    r"\S+\s+"                             
    r"sshd\[\d+\]:\s+"                    
    r"Accepted password for (?P<user>\S+) "
    r"from (?P<ip>\S+) "
    r"port \d+ ssh2"
)

FAILED = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+"        
    r"(?P<day>\d{1,2})\s+"                
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"     
    r"\S+\s+"                             
    r"sshd\[\d+\]:\s+"                    
    r"Failed password for (?P<user>\S+) "
    r"from (?P<ip>\S+) "
    r"port \d+ ssh2"
)
 
INVALID_USER=re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+"        
    r"(?P<day>\d{1,2})\s+"                
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"     
    r"\S+\s+"                             
    r"sshd\[\d+\]:\s+"                    
    r"Invalid user (?P<user>\S+) "
    r"from (?P<ip>\S+) "
    r"port \d+"
)
 
FAILED_INVALID=re.compile(
     r"(?P<month>[A-Z][a-z]{2})\s+"        
        r"(?P<day>\d{1,2})\s+"                
        r"(?P<time>\d{2}:\d{2}:\d{2})\s+"     
        r"\S+\s+"                             
        r"sshd\[\d+\]:\s+"                    
        r"Failed password for invalid user (?P<user>\S+) "
        r"from (?P<ip>\S+) "
        r"port \d+ ssh2"
)
SSH_PATTERNS = [
    (FAILED,         "ssh_failed_login",        "low"),
    (FAILED_INVALID, "ssh_failed_invalid_user", "medium"),
    (INVALID_USER,   "ssh_invalid_user",        "medium"),
    (ACCEPTED,       "ssh_accepted_login",      "low"),
]

def build_stamp(YEAR,month, day, time):
    text = f"{YEAR} {month} {day} {time}"
    try:
        d = datetime.strptime(text, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")
def check_ip(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None
def parse_ssh_line(line):
    line = line.strip()
    for pattern, event_type, severity in SSH_PATTERNS:
        m = pattern.match(line)
        if m:
            stamp = build_stamp(YEAR,m.group("month"),m.group("day"),m.group("time"))
            if stamp is None:
                return None, "invalid date"
            ip =check_ip(m.group("ip"))                    
            if ip is None:
                return None, "invalid IP"
            return {"timestamp":stamp, "type":event_type, "severity":severity, "source":"ssh","ip":ip,"status_code":None,"summary":f"{event_type} for {m.group('user')} for {ip}","raw":line}, None
    return None, "unknown format"
HTTP_LINE = re.compile(
    r"(?P<ip>\S+) "                          
    r"\S+ \S+ "                              
    r"\[(?P<time>[^\]]+)\] "                 
    r"\"(?P<method>\S+) (?P<path>\S+) [^\"]*\" "   
    r"(?P<status>\d{3}) "                    
    r"\S+ "                                  
    r"\"[^\"]*\" "                           
    r"\"[^\"]*\""                            
)


def build_http_stamp(text):
    try:
        d = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_http(status):
    if 200 <= status < 400:
        return "http_request", "low"
    if 400 <= status < 500:
        return "http_client_error", "medium"
    if 500 <= status < 600:
        return "http_server_error", "medium"
    return "http_request", "unknown"


def parse_http_line(line):
    line = line.strip()
    m = HTTP_LINE.match(line)
    if m is None:
        return None, "unknown format"
    stamp = build_http_stamp(m.group("time"))
    if stamp is None:
        return None, "invalid date"
    ip = check_ip(m.group("ip"))
    if ip is None:
        return None, "invalid IP"
    status = int(m.group("status"))
    event_type, severity = classify_http(status)
    return {
        "timestamp": stamp,
        "source": "http",
        "ip": ip,
        "type": event_type,
        "severity": severity,
        "status_code": status,
        "summary": f"{m.group('method')} {m.group('path')} returned {status} for {ip}",
        "raw": line,
    }, None
                          