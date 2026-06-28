import re
import email
from email import policy
from datetime import datetime
import email.utils

class RozaHeaderParser:
    def __init__(self, msg_object):
        self.msg = msg_object
        self.hops = []
        self.originating_ip = "N/A"
        self.time_drift_seconds = 0

    def get_key_headers(self):
        """استخراج العناوين الرئيسية للرسالة"""
        return {
            "From": str(self.msg.get("From", "N/A")),
            "Reply-To": str(self.msg.get("Reply-To", "N/A")),
            "Return-Path": str(self.msg.get("Return-Path", "N/A")),
            "To": str(self.msg.get("To", "N/A")),
            "Subject": str(self.msg.get("Subject", "N/A")),
            "Date": str(self.msg.get("Date", "N/A")),
            "Message-ID": str(self.msg.get("Message-ID", "N/A"))
        }

    def analyze_alignment(self):
        """فحص تطابق الدومينات لكشف التزوير (Alignment Matrix)"""
        headers = self.get_key_headers()
        from_header = headers["From"]
        return_path = headers["Return-Path"]

        from_domain = "N/A"
        domain_match = re.search(r"@([a-zA-Z0-9.\-_]+)", from_header)
        if domain_match:
            from_domain = domain_match.group(1).strip(">").strip().lower()

        # التحقق من تطابق From Domain مع Return-Path
        return_path_clean = return_path.strip("<>").lower()
        spf_alignment = "PASS" if from_domain in return_path_clean else "FAIL"
        
        # كشف الأنومالي في الـ Message-ID
        msg_id = headers["Message-ID"]
        msg_id_alignment = "PASS"
        if msg_id != "N/A":
            msg_id_domain_match = re.search(r"@([a-zA-Z0-9.\-_]+)", msg_id)
            if msg_id_domain_match:
                msg_id_domain = msg_id_domain_match.group(1).strip(">").strip().lower()
                if from_domain != msg_id_domain and "proton" in msg_id_domain:
                    msg_id_alignment = "FAIL (Spoofed via Free Service)"

        return {
            "from_domain": from_domain,
            "spf_alignment": spf_alignment,
            "msg_id_alignment": msg_id_alignment
        }

    def parse_routing_and_drift(self):
        """تحليل خط السير وفروق التوقيت والـ Hops"""
        headers = self.get_key_headers()
        received_headers = self.msg.get_all("Received", [])
        
        # 1. حساب الـ Hops
        for i, hop in enumerate(reversed(received_headers), 1):
            ip_match = re.search(r"\[([a-fA-F0-9.:]+)\]|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", hop)
            time_match = re.search(r";\s*([^(\r\n)]+)$", hop)
            from_match = re.search(r"from\s+([a-zA-Z0-9.\-_]+)", hop)
            by_match = re.search(r"by\s+([a-zA-Z0-9.\-_]+)", hop)

            hop_ip = ip_match.group(0).strip("[]") if ip_match else "Unknown"
            hop_time = time_match.group(1).strip() if time_match else "Unknown"
            from_host = from_match.group(1) if from_match else "Unknown"
            by_host = by_match.group(1) if by_match else "Unknown"

            if i == 1 and hop_ip != "Unknown":
                self.originating_ip = hop_ip

            self.hops.append({
                "hop": i, "ip": hop_ip, "time": hop_time,
                "from_host": from_host, "by_host": by_host
            })

        # 2. حساب الـ Time Drift (فرق توقيت الإرسال عن أول سيرفر استقبل الرسالة)
        if headers["Date"] != "N/A" and self.hops:
            try:
                date_sent = email.utils.parsedate_to_datetime(headers["Date"])
                first_hop_time = email.utils.parsedate_to_datetime(self.hops[0]["time"])
                self.time_drift_seconds = abs((first_hop_time - date_sent).total_seconds())
            except:
                self.time_drift_seconds = 0

        return {
            "originating_ip": self.originating_ip,
            "total_hops": len(self.hops),
            "time_drift_hours": round(self.time_drift_seconds / 3600, 2),
            "hops_route": self.hops
        }
