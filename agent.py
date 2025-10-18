import time, requests, random
API = "http://127.0.0.1:8000/ingest"
HOST = "lab-host"

def send(events):
    r = requests.post(API, json=events, timeout=5)
    print(r.json())

def simulate():
    # simulate some failed logins
    fail_src = f"192.168.1.{random.randint(10,200)}"
    events = []
    for _ in range(random.randint(5,7)):  # trigger brute-force rule
        events.append({"host": HOST, "source_ip": fail_src, "event_type": "auth_fail",
                       "username": "student", "raw": "Failed password for student"})
    # simulate port scan
    scan_src = f"10.0.0.{random.randint(2,200)}"
    ports = random.sample(range(20,200), 22)  # >20 unique ports
    for p in ports:
        events.append({"host": HOST, "source_ip": scan_src, "event_type": "conn",
                       "dest_port": p, "raw": f"TCP SYN to port {p}"})
    # sudo fails
    for _ in range(3):
        events.append({"host": HOST, "source_ip": "127.0.0.1", "event_type": "sudo_fail",
                       "raw": "sudo: authentication failure"})
    send(events)

if __name__ == "__main__":
    while True:
        simulate()
        time.sleep(45)
