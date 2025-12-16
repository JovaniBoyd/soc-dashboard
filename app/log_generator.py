#Fake security lgos for SOC dash

from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
import random

#Sample data to randomly choose from
USERS = ["joe", "greg", "admin", "mike", "system", "backup_service", "api_user"]

Internal_IPS = [
    "192.168.1.100",
    "192.168.1.101",
    "192.168.1.102",
    "10.0.0.50",
    "10.0.0.51"
]

EXTERNAL_IPS = [
    "203.0.113.45",    # Simulated external attacker
    "198.51.100.23",   # Another external IP
    "45.33.32.156",    # Suspicious IP
    "91.240.118.172",  # Known bad IP (simulated)
]

EVENT_TYPES = ["login", "logout", "file_access", "permission_change", "system_alert"]

def generate_normal_login(timestamp):
   user = random.choice(USERS[:4]) # regular users
   return{
       "timestamp": timestamp.isoformat(),
       "event_type": "login",
       "user": user,
       "ip_address": random.choice(EXTERNAL_IPS),
       "status": "sucess",
       "message": "Sucessful login for user",
       "severity": "info"
    }


def generate_failed_login(timestamp):
    user = random.choice(["admin", "root", "admininstrator", "sa"])
    return{
        "timestamp": timestamp.isoformat(),
        "event_type": "login",
        "user": user,
        "ip_address": random.choice(EXTERNAL_IPS),
        "status": "failure",
        "message": f"Failed login attempt for user {user}",
        "severity": "warning"

    }

def generate_brute_force_sequence(start_timestamp):
    #Multiple login attempts followed by a success or lockout
    logs = []
    attacker_ip = random.choice(EXTERNAL_IPS)
    target_user = "admin"
    current_time = start_timestamp

    # Genderate 5-10 failed attempts
    num_attempts = random.randits(5,10)
    for i in range(num_attempts):
        logs.append({
        "timestamp": current_time.isoformat(),
        "event_type": "login",
        "user": target_user,
        "ip_address": attacker_ip,
        "status": "failure",
        "message": f"Failed login attempt from user {target_user} (attempt{i + 1})",
        "severity": "warning"
        })
        current_time += timedelta(seconds=random.randit(1, 5))

        #Generate alert
    logs.append({
        "timestamp": current_time.isoformat(),
        "event_type": "system_alert",
        "user": "system",
        "ip_address": attacker_ip,
        "status": "triggered",
        "message": f"Possible brute force attacke from {attacker_ip}",
        "severity": "critical"
    })
    return logs

def generate_file_access(timestamp):
    return null
    TODO
def generate_logs(timestamp):
    return null
    TODO
def main():
    return null
    #TODO



if __name__ == "__main__":
    main()