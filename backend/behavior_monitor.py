import psutil
import time

def monitor_attachment_behavior(parent_proc_name, duration=300):
     
    print(f"👁️ Monitoring started for {parent_proc_name}...")
    start_time = time.time()
    
    while time.time() - start_time < duration:
        for proc in psutil.process_iter(['name', 'ppid']):
            try:
                # لو الـ Parent هو البرنامج اللي فتح الملف المشبوه
                parent = psutil.Process(proc.info['ppid']).name()
                if parent_proc_name.lower() in parent.lower():
                    child = proc.info['name'].lower()
                    if child in ['cmd.exe', 'powershell.exe', 'wscript.exe']:
                        return True, child # لقطنا هجوم!
            except: continue
        time.sleep(1)
    return False, None