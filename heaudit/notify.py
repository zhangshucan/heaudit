import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, date
from heaudit.db import ComplianceDB


class Notifier:
    """合规通知 — 邮件推送"""

    def __init__(self, smtp_host: str, smtp_port: int, sender_email: str, sender_password: str, db: ComplianceDB = None):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.sender_email = sender_email
        self.sender_password = sender_password
        self.db = db or ComplianceDB()

    def send_email(self, to_email: str, subject: str, body: str, html: bool = False) -> bool:
        try:
            msg = MIMEMultipart()
            msg["From"] = self.sender_email
            msg["To"] = to_email
            msg["Subject"] = subject
            subtype = "html" if html else "plain"
            msg.attach(MIMEText(body, subtype, "utf-8"))
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, context=context) as server:
                server.login(self.sender_email, self.sender_password)
                server.sendmail(self.sender_email, to_email, msg.as_string())
            return True
        except Exception:
            return False

    def send_pending_notifications(self, project_id: str, to_email: str) -> int:
        """发送所有未读通知"""
        pending = self.db.get_pending_notifications(project_id)
        sent = 0
        for n in pending:
            success = self.send_email(to_email, n["title"], n["body"])
            if success:
                self.db.mark_notification_read(n["id"])
                sent += 1
        return sent

    def send_compliance_summary(self, to_email: str, project_id: str, project_name: str) -> bool:
        """发送合规摘要邮件"""
        latest = self.db.get_latest_scan(project_id)
        if not latest:
            return self.send_email(to_email, f"{project_name} 合规摘要",
                                   "尚未进行过合规扫描，请先运行 heaudit check。")
        results = self.db.get_scan_results(latest["id"])
        hard_blocks = [r for r in results if not r["passed"] and r["severity"] == "hard_block"]
        soft_blocks = [r for r in results if not r["passed"] and r["severity"] == "soft_block"]

        body = f"""<html><body>
<h2>{project_name} 合规扫描摘要</h2>
<p>扫描时间: {latest['started_at']}</p>
<p>耗时: {latest['duration_ms']}ms</p>
<hr>
<h3>总览</h3>
<table border="1" cellpadding="6" cellspacing="0">
<tr><td>扫描规则</td><td>{latest['total_rules']}</td></tr>
<tr><td>✅ 通过</td><td>{latest['passed']}</td></tr>
<tr><td>❌ 未通过</td><td>{latest['failed']}</td></tr>
<tr><td>🔴 硬阻断</td><td>{latest['hard_blocks']}</td></tr>
<tr><td>🟡 软阻断</td><td>{latest['soft_blocks']}</td></tr>
<tr><td>📊 评分</td><td>{latest['passed'] * 100 // max(latest['total_rules'], 1)}/100</td></tr>
</table>
"""
        if hard_blocks:
            body += "<h3>🔴 硬阻断项（必须修复）</h3><ul>"
            for r in hard_blocks:
                body += f"<li><b>{r['rule_id']}</b>: {r['detail']}"
                if r.get("fix_hint"):
                    body += f"<br><i>修复: {r['fix_hint']}</i>"
                body += "</li>"
            body += "</ul>"

        if soft_blocks:
            body += "<h3>🟡 软阻断项（建议修复）</h3><ul>"
            for r in soft_blocks:
                body += f"<li><b>{r['rule_id']}</b>: {r['detail']}</li>"
            body += "</ul>"

        body += f"""<hr>
<p style="color:#666;font-size:12px">
本邮件由 河审 Heaudit 自动生成。回复无效。<br>
如需停止接收，请在控制台关闭通知。
</p></body></html>"""

        return self.send_email(to_email, f"[河审] {project_name} 合规报告 {date.today().isoformat()}", body, html=True)

    def send_regulation_alert(self, to_email: str, project_name: str, source_name: str, url: str) -> bool:
        subject = f"[河审] 法规变更警报 — {source_name}"
        body = f"""<html><body>
<h2>法规源变更通知</h2>
<p><b>{project_name}</b> 引用的法规源 <b>{source_name}</b> 发生了内容变更。</p>
<p>变更源: {url}</p>
<p>检测时间: {datetime.now().isoformat(timespec='seconds')}</p>
<hr>
<p style="font-size:14px"><b>建议操作:</b> 重新运行合规扫描以获取最新的合规检查结果。</p>
<p style="color:#666;font-size:12px">本邮件由 河审 Heaudit 自动生成。</p>
</body></html>"""
        return self.send_email(to_email, subject, body, html=True)
