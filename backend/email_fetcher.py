import imaplib
import email
from email.header import decode_header

def connect_to_email(email_user, email_pass, imap_server):
    try:
        mail = imaplib.IMAP4_SSL(imap_server)
        mail.login(email_user, email_pass)
        return mail
    except Exception as e:
        print(f"❌ Connection Error: {e}")
        return None

def fetch_latest_emails(mail, limit=1):
    mail.select("INBOX")
    # البحث عن الإيميلات غير المقروءة فقط
    status, messages = mail.search(None, 'UNSEEN')
    
    email_list = []
    if status == "OK" and messages[0]:
        # الحصول على IDs لآخر إيميلات
        ids = messages[0].split()
        for i in ids[-limit:]:
            res, msg_data = mail.fetch(i, "(RFC822)")
            for response_part in msg_data:
                if isinstance(response_part, tuple):
                    msg = email.message_from_bytes(response_part[1])
                    
                    # فك تشفير العنوان (Subject)
                    subject, encoding = decode_header(msg["Subject"])[0]
                    if isinstance(subject, bytes):
                        subject = subject.decode(encoding if encoding else "utf-8")
                    
                    email_list.append({
                        "id": i,
                        "subject": subject,
                        "from": msg.get("From"),
                        "body": msg.get_payload(),
                        "headers": msg
                    })
    return email_list