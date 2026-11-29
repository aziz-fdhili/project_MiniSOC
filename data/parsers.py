import re
from datetime import datetime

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
from datetime import datetime

YEAR = 2026

def build_stamp(month, day, time):
    text = f"{YEAR} {month} {day} {time}"
    try:
        d = datetime.strptime(text, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")
def parse_ssh_line(line):
    line = line.strip()
    for pattern, event_type, severity in SSH_PATTERNS:
        m = pattern.match(line)
        if m:
            stamp = build_stamp(m.group("month"), m.group("day"), m.group("time"))
            if stamp is None:
                return None              
            return {"date":stamp, "etype":event_type, "sev":severity}
    return None                          