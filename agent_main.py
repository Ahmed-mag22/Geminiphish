import json
import time
import os
import pandas as pd
from plyer import notification
from dotenv import load_dotenv

# استيراد الوظائف من الملفات الخلفية
from backend.email_fetcher import connect_to_email, fetch_latest_emails
from backend.reputation import check_domain_vt, check_ip_abuse, calculate_advanced_score
from backend.siem_connector import send_alert
from backend.behavior_monitor import monitor_attachment_behavior
from backend.header_parser import extract_sender_ip, check_auth_headers, check_return_path_match

# 1. تحميل الأسرار من ملف .env (الخزنة)
load_dotenv()
EMAIL_USER = os.getenv("EMAIL_USER")
EMAIL_PASS = os.getenv("EMAIL_PASS")
VT_KEY = os.getenv("VT_API_KEY")
ABUSE_KEY = os.getenv("ABUSE_API_KEY")

# 2. تحميل الإعدادات العامة من config.json
with open('config.json') as f:
    config = json.load(f)

def send_desktop_notify(title, message):
    """إرسال تنبيه لويندوز"""
    try:
        notification.notify(
            title=title,
            message=message,
            app_name="PhishGuard AI",
            timeout=10
        )
    except Exception as e:
        print(f"❌ Notification Error: {e}")

def log_to_csv(data):
    """تسجيل النتائج للداشبورد"""
    file_name = 'scan_results.csv'
    df = pd.DataFrame([data])
    df.to_csv(file_name, mode='a', index=False, header=not os.path.exists(file_name))

def run_agent():
    print("🛡️ PhishGuard PRO is LIVE & Monitoring...")
    print(f"🔐 Security Mode: Environment Variables Loaded (User: {EMAIL_USER})")
    
    while True:
        # استخدام البيانات من الـ .env والـ config معاً
        mail = connect_to_email(
            EMAIL_USER, 
            EMAIL_PASS,
            config['email_settings']['imap_server']
        )
        
        if mail:
            new_emails = fetch_latest_emails(mail)
            
            if not new_emails:
                print("😴 No new unread emails.")
            
            for em in new_emails:
                print("-" * 60)
                subject = em['subject']
                domain = em['from'].split('@')[-1].replace('>', '').strip()
                
                # --- [A] Reputation & Identity Checks (Using VT_KEY & ABUSE_KEY) ---
                vt_res = check_domain_vt(domain, VT_KEY)
                sender_ip = extract_sender_ip(em['headers'])
                abuse_score = 0
                if sender_ip:
                    abuse_res = check_ip_abuse(sender_ip, ABUSE_KEY)
                    abuse_score = abuse_res['score']

                auth_data = check_auth_headers(em['headers'])
                path_match = check_return_path_match(em['headers'], em['from'])
                
                # --- [B] Behavioral Penalty ---
                behavior_penalty = 0
                attachments = em.get('attachments', [])
                if attachments:
                    print(f"📎 Attachments detected: {attachments}")
                    for file in attachments:
                        if str(file).lower().endswith(('.exe', '.scr', '.vbs', '.js', '.zip', '.rar')):
                            behavior_penalty += 35
                            print(f"⚠️ Dangerous file type: {file}")

                # --- [C] Smart Scoring ---
                final_score = calculate_advanced_score(
                    vt_res['score'], 
                    abuse_score, 
                    subject, 
                    auth_data, 
                    path_match
                )
                final_score = min(final_score + behavior_penalty, 100)
                
                # تحديد الحالة بناءً على الـ threshold من الـ config
                status = "Malicious" if final_score >= config['rules']['risk_threshold'] else "Safe"

                # --- [D] Smart Notifications ---
                identity_failed = (auth_data['spf'] == 'fail' or auth_data['dkim'] == 'fail')
                
                if not path_match and identity_failed:
                    send_desktop_notify("🚨 Spoofing Detected!", f"Identity Trust Failed: {domain}")
                elif behavior_penalty >= 30:
                    send_desktop_notify("⚠️ Critical Attachment", f"Dangerous file in: {subject[:20]}")
                elif status == "Malicious":
                    send_desktop_notify("🚨 Threat Blocked", f"Phishing detected ({final_score}%)")

                # --- [E] Logging & Actions ---
                scan_data = {
                    "Timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "Subject": subject,
                    "Domain": domain,
                    "SPF": auth_data['spf'],
                    "DKIM": auth_data['dkim'],
                    "Path_Match": "Yes" if path_match else "No",
                    "Final_Score": final_score,
                    "Status": status
                }
                log_to_csv(scan_data)
                
                # منطق الحجر الصحي (Quarantine Logic)
                if status == "Malicious":
                    print(f"🚫 [QUARANTINE] High risk detected! Isolating email: {subject}")
                    send_alert("HIGH_RISK_EMAIL", scan_data)
                    
                    # مراقبة العمليات الحية
                    threat_found, proc = monitor_attachment_behavior("winword.exe") 
                    if threat_found:
                        send_alert("BEHAVIORAL_THREAT", {"process": proc}, severity="CRITICAL")
                else:
                    print(f"✅ [SAFE] Email verified: {subject} | Score: {final_score}%")

            mail.logout()
        
        # الانتظار حسب الفترة المحددة في الإعدادات
        time.sleep(config['email_settings']['check_interval'])

if __name__ == "__main__":
    run_agent()