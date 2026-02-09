import streamlit as st
import pandas as pd
import plotly.express as px
import os
from streamlit_autorefresh import st_autorefresh

st.set_page_config(page_title="PhishGuard UI", page_icon="🛡️", layout="wide")

# تحديث تلقائي كل 10 ثواني
st_autorefresh(interval=10000, key="datarefresh")

st.title("🛡️ PhishGuard Security Monitor")

CSV_FILE = 'scan_results.csv'

if os.path.exists(CSV_FILE):
    try:
        df = pd.read_csv(CSV_FILE, on_bad_lines='skip')

        if not df.empty:
            # --- [Logic] تحسين وصف المخاطر بناءً على السكور ---
            def get_risk_label(row):
                score = row.get('Final_Score', 0)
                if score >= 70:
                    return "🚨 High Risk (Malicious)"
                elif score >= 40:
                    return "⚠️ Medium Risk (Suspicious)"
                else:
                    return "✅ Low Risk (Safe)"

            df['Risk_Level'] = df.apply(get_risk_label, axis=1)

            # صف الإحصائيات
            m1, m2, m3 = st.columns(3)
            total = len(df)
            malicious = len(df[df['Status'].astype(str).str.contains('Malicious', na=False)])
            
            m1.metric("Total Emails Scanned", total)
            m2.metric("Threats Blocked", malicious)
            safety_rate = ((total - malicious) / total) * 100 if total > 0 else 100
            m3.metric("Safety Rate", f"{safety_rate:.1f}%")

            st.divider()

            col_left, col_right = st.columns([2, 1])

            with col_left:
                st.subheader("📑 Recent Analysis Report")
                # عرض الأعمدة اللي تهم الموظف وتطمنه
                display_cols = ['Timestamp', 'Subject', 'Domain', 'Final_Score', 'Status']
                final_display = [c for c in display_cols if c in df.columns]
                
                st.dataframe(
                    df[final_display].sort_values(by="Timestamp", ascending=False), 
                    use_container_width=True,
                    hide_index=True
                )

            with col_right:
                st.subheader("📊 Threat Distribution")
                # الرسم البياني الآن يعبر عن مستويات الخطورة الحقيقية
                fig = px.pie(df, names='Risk_Level', hole=0.4, 
                             color_discrete_map={
                                 "🚨 High Risk (Malicious)": "#ff4b4b",
                                 "⚠️ Medium Risk (Suspicious)": "#ffa500",
                                 "✅ Low Risk (Safe)": "#2ecc71"
                             })
                st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("The log file is empty. Monitoring...")
    except Exception as e:
        st.error(f"❌ Error: {e}")
else:
    st.info("👋 Welcome! Run 'agent_main.py' to start monitoring.")