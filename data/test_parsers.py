from parsers import ACCEPTED, FAILED, INVALID_USER, FAILED_INVALID
from parsers import check_ip

patterns = {
    "accepted": ACCEPTED,
    "failed": FAILED,
    "invalid_user": INVALID_USER,
    "failed_invalid": FAILED_INVALID,
    

}

lines = [
    ("accepted login",      "Nov 16 10:20:45 server sshd[1301]: Accepted password for alice from 198.51.100.20 port 40122 ssh2"),
    ("failed login",        "Nov 16 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2"),
    ("invalid user login",   "Nov 25 18:31:12 ubuntu-server sshd[1205]: Invalid user hacker from 198.51.100.20 port 44121"),
    ("failed login for invalid user", "Nov 25 18:31:10 ubuntu-server sshd[1204]: Failed password for invalid user test from 198.51.100.20 port 44120 ssh2")
    
]

for label, line in lines:
    hits = [name for name, p in patterns.items() if p.match(line)]
    print(label, "->", hits)
matched = unmatched = 0
with open("data/auth_demo.log", encoding="utf-8") as f:
    for number, raw_line in enumerate(f, start=1):
        hits = [n for n, p in patterns.items() if p.match(raw_line.strip())]
        if len(hits) == 1:
            matched += 1
        else:
            unmatched += 1
            print("line", number, hits, "->", raw_line.strip())
print(matched, "matched,", unmatched, "not matched")
from parsers import parse_ssh_line

print(parse_ssh_line("Nov 16 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2"))
print(parse_ssh_line("Nov 16 10:20:45 server sshd[1301]: Accepted password for alice from 198.51.100.20 port 40122 ssh2"))
print(parse_ssh_line("Feb 30 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2"))
print(parse_ssh_line("hello"))  


print(check_ip("203.0.113.5"))
print(check_ip("999.1.1.1"))
print(check_ip("abc"))  


tests = [
    ("good",     "Nov 16 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2"),
    ("bad date", "Feb 30 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2"),
    ("bad IP",   "Nov 16 10:15:02 server sshd[1234]: Failed password for root from 999.1.1.1 port 52814 ssh2"),
    ("garbage",  "hello"),
]
for label, line in tests:
    event, error = parse_ssh_line(line)
    print(label, "->", event, "|", error)
from parsers import parse_ssh_line
event, error = parse_ssh_line("Nov 16 10:15:02 server sshd[1234]: Failed password for root from 203.0.113.5 port 52814 ssh2")
print(sorted(event.keys()))
