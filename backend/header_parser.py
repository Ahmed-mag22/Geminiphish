import re

def extract_sender_ip(email_headers):
    received_headers = email_headers.get_all('Received')
    if not received_headers: return None
    ip_pattern = r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]'
    for header in received_headers:
        matches = re.findall(ip_pattern, header)
        if matches:
            for ip in matches:
                if not ip.startswith(('10.', '192.168.', '172.16.')) and ip != '127.0.0.1':
                    return ip
    return None

def check_auth_headers(headers):
    """يفحص نتائج SPF, DKIM, DMARC التي سجلها سيرفر الإيميل"""
    auth_results = headers.get('Authentication-Results', '')
    if not auth_results:
        return {"spf": "neutral", "dkim": "neutral", "dmarc": "neutral"}
    
    res = auth_results.lower()
    return {
        "spf": "pass" if "spf=pass" in res else "fail" if "spf=fail" in res else "neutral",
        "dkim": "pass" if "dkim=pass" in res else "fail" if "dkim=fail" in res else "neutral",
        "dmarc": "pass" if "dmarc=pass" in res else "fail" if "dmarc=fail" in res else "neutral"
    }

def check_return_path_match(headers, from_email):
    return_path = headers.get('Return-Path', '').replace('<', '').replace('>', '').strip().lower()
    from_addr = from_email.lower()
    
    # الشركات الموثوقة اللي بتبعت بالنيابة عن غيرها (Known ESPs)
    trusted_senders = ['sendgrid.net', 'mailchimp.com', 'amazonses.com', 'mandrillapp.com', 'google.com']
    
    # استخراج دومين الـ Return Path
    if '@' in return_path:
        rp_domain = return_path.split('@')[-1]
        from_domain = from_addr.split('@')[-1].replace('>', '').strip()
        
        # 1. لو الدومينات متطابقة -> Safe
        if rp_domain == from_domain:
            return True
        
        # 2. لو الـ Return Path من خدمة موثوقة -> Safe
        if any(trusted in rp_domain for trusted in trusted_senders):
            return True
            
    return False # لو مفيش تطابق ومش تبع خدمة موثوقة، يبقى فيه شك