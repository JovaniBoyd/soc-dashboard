#Fake security lgos for SOC dash

from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
import random

#Sample data to randomly choose from
USERS = ["joe", "greg", "admin", "mike", "system", "backup_service", "api_user"]

INTERNAL_IPS = [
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
    num_attempts = random.randint(5, 10)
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
        current_time += timedelta(seconds=random.randint(1, 5))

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
    files = [
        "/etc/passwd",
        "/var/log/auth.log",
        "/home/user/documents/report.pdf",
        "/data/customers.csv",
        "/config/database.yml"
    ]
    user = random.choice(USERS)
    accessed_file = random.choice(files)

    # sus files
    if accessed_file in ["/etc/psswd", "/data/customers.csv"] and user not in ["admin", "system"]:
        severity = "warning"
        status = "suspicious"
        message = f"Unsusual file access: {user} accessed {accessed_file}" 
    else:
        severity = "info"
        status = "success"
        message = f"File accessed: {accessed_file}"

    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "file_access",
        "user": "system",
        "ip_address": random.choice(INTERNAL_IPS),
        "status": status,
        "message": message,
        "severity": severity,
        "file_path": accessed_file
    }
    
def generate_logs(num_logs=100, days_back=7):
    '''
    Args: 
    - num_logs: number of logs to gen
    - days_back: how many days of logs
    Return list of dictionaries
    '''
    logs = []
    end_time = datetime.now()
    start_time = end_time - timedelta(days=days_back)
    # Generate Normal Activity (70%)
    normal_count = int(num_logs * 0.7)
    for _ in range(normal_count):
        random_seconds = random.randint(0, days_back * 24 * 60 * 60)
        timestamp = start_time + timedelta(seconds=random_seconds)

        event_choice = random.random()
        if event_choice < 0.6:
            logs.append(generate_normal_login(timestamp))
        else:
            logs.append(generate_file_access(timestamp))

    #Generate sus activity (20% of logs)
    sus_count = int(num_logs * 0.2)
    for _ in range(sus_count):
        random_seconds = random.randint(0, days_back * 24 * 60 * 60)
        timestamp = start_time + timedelta(seconds=random_seconds)
        logs.append(generate_failed_login(timestamp))

    # Gen brute force sequences (10%)
    num_attacks = max(1, num_logs // 50) #At least 1 for larger datasets
    for _ in range(num_attacks):
        random_secs = random.randint(0, days_back * 24 * 60 * 60)
        timestamp = start_time + timedelta(seconds= random_secs)
        logs.extend(generate_brute_force_sequence(timestamp))

    # Sort by timestamp
    logs.sort(key=lambda x: x["timestamp"])

    return logs

def main():
    # Connect to elastic search
    es = Elasticsearch(
        "http://localhost:9200",
        verify_certs=False,
        ssl_show_warn=False
    )
    #verify
    try:
        info = es.info()
        print(f"Connect to elasticsearch {info['version']['number']}")
    except Exception as e:
        print(f"Could not connect: {e}")
        return
    
    #Generate Logs
    print("\nGenerating fake security logs...")
    logs = generate_logs(num_logs=200, days_back=7)
    print(f"Generated {len(logs)} log entries")

    #Index logs into Elasticsearch
    print("\nIndexing logs into Elasticsearch...")
    success_count = 0
    error_count = 0

    for log in logs:
        try:
            es.index(index="security-logs", document=log)
            success_count += 1
        except Exception as e:
            print(f"Error indexting document: {e}")
            error_count += 1

    print(f"\nComplete!")
    print(f" Successfully indexed: {success_count}")
    print(f" Erros: {error_count}")

    # Count by severity
    severity_query = {
        "size": 0,
        "aggs": {
            "severity_counts": {
                "terms": {"field": "severity.keyword"}
            }
        }
    }
    result = es.search(index="security-logs", body=severity_query)
    print("\nLogs by severity:")
    for bucket in result["aggregations"]["severity_counts"]["buckets"]:
        print(f"{bucket['key']}: {bucket['doc_count']}")

    # Count by event type
    event_query = {
        "size": 0,
        "aggs": {
            "event_counts":{
                "terms": {"field": "event_type.keyword"}
            }
        }
    }

    result = es.search(index="security-logs", body=event_query)
    print("\nLogs by event type:")
    for bucket in result["aggregations"]["event_counts"]["buckets"]:
        print(f"{bucket['key']}: {bucket['doc_count']}")





if __name__ == "__main__":
    main()