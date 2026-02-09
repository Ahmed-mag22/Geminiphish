@echo off
title PhishGuard AI - Security System Launcher
echo --------------------------------------------------
echo [!] Starting PhishGuard AI Components...
echo --------------------------------------------------

:: تشغيل الـ Agent في نافذة منفصلة
start "PhishGuard Agent" cmd /k "python agent_main.py"

:: تشغيل الداشبورد في نافذة منفصلة
start "PhishGuard Dashboard" cmd /k "python -m streamlit run backend/dashboard.py"

echo [OK] Both Agent and Dashboard are launching.
echo [!] Close the CMD windows to stop the system.
echo --------------------------------------------------
pause