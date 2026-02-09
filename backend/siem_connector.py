import socket
import json
from plyer import notification

def send_alert(alert_type, details, severity="High"):
    # 1. تنبيه للمستخدم على الويندوز (Desktop Notification)
    notification.notify(
        title=f"🚨 {alert_type}",
        message=f"Threat Level: {severity}\nAction: Monitoring Started",
        timeout=10
    )

    # 2. تنبيه للـ SIEM (JSON via UDP)
    payload = json.dumps({
        "alert": alert_type,
        "severity": severity,
        "details": details
    })
    
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(payload.encode(), ("127.0.0.1", 514))
    except:
        print("SIEM not reachable, logged locally.")