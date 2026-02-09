import requests
import json
import os
import time

CACHE_FILE = 'reputation_cache.json'

def load_cache():
    """تحميل الذاكرة المؤرشفة من الملف"""
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'r') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_to_cache(key, result):
    """حفظ نتيجة فحص في الذاكرة"""
    cache = load_cache()
    cache[key] = {
        "result": result,
        "timestamp": time.time()
    }
    with open(CACHE_FILE, 'w') as f:
        json.dump(cache, f, indent=4)

def check_domain_vt(domain, api_key):
    # 1. البحث في الـ Cache أولاً لتوفير الـ API
    cache = load_cache()
    if domain in cache:
        # لو النتيجة بقالها أقل من 24 ساعة، استخدمها
        if time.time() - cache[domain]['timestamp'] < 86400:
            return cache[domain]['result']

    if not api_key or api_key == "YOUR_VT_KEY_HERE":
        return {"score": 0, "status": "No API Key"}

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": api_key}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            total_engines = sum(stats.values())
            risk_score = ((malicious + suspicious) / total_engines) * 100 if total_engines > 0 else 0
            
            final_result = {
                "score": round(risk_score, 2),
                "malicious_count": malicious,
                "status": "Success"
            }
            # حفظ في الـ Cache
            save_to_cache(domain, final_result)
            return final_result
        else:
            return {"score": 0, "status": f"API Error: {response.status_code}"}
    except Exception as e:
        return {"score": 0, "status": f"Error: {str(e)}"}

def check_ip_abuse(ip_address, api_key):
    # الـ Cache للـ IP برضه
    cache = load_cache()
    if ip_address in cache:
        if time.time() - cache[ip_address]['timestamp'] < 86400:
            return cache[ip_address]['result']

    if not api_key or api_key == "YOUR_ABUSE_KEY":
        return {"score": 0, "status": "No API Key"}

    url = 'https://api.abuseipdb.com/api/v2/check'
    params = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': api_key}

    try:
        response = requests.get(url, headers=headers, params=params)
        if response.status_code == 200:
            data = response.json()
            final_result = {
                "score": data['data']['abuseConfidenceScore'],
                "country": data['data']['countryCode'],
                "status": "Success"
            }
            save_to_cache(ip_address, final_result)
            return final_result
    except:
        pass
    return {"score": 0, "status": "Error"}

def calculate_advanced_score(vt_score, abuse_score, subject, auth_results, path_match):
    # 1. نقاط السمعة (وزن 50%)
    base_score = (vt_score * 0.3) + (abuse_score * 0.2)
    
    # 2. نقاط الكلمات المفتاحية (وزن 20% - بحد أقصى 20 نقطة)
    danger_words = ['urgent', 'verify', 'bank', 'login', 'password', 'action required']
    content_score = sum(10 for word in danger_words if word in subject.lower())
    
    # 3. نقاط الـ Authentication (وزن 30%)
    auth_penalty = 0
    if auth_results['spf'] == 'fail': auth_penalty += 15
    if auth_results['dkim'] == 'fail': auth_penalty += 15
    if not path_match: auth_penalty += 20 # خطر كبير لو الـ Return-Path مختلف
    
    final_score = base_score + min(content_score, 20) + auth_penalty
    return round(min(final_score, 100), 2)