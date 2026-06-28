class RozaScoreEngine:
    def __init__(self, header_analysis, body_analysis, attachment_analysis):
        self.headers = header_analysis
        self.body = body_analysis
        self.attachments = attachment_analysis
        self.score = 0.0
        self.reasons = []

    def calculate_malicious_score(self):
        """حساب السكور بناءً على مصفوفة أوزان التهديد (Threat Weight Matrix)"""
        
        # 1. زاوية الـ Headers
        if self.headers.get("spf_alignment") == "FAIL":
            self.score += 20.0
            self.reasons.append("SPF/Return-Path Domain Alignment Validation Failed.")
            
        if "FAIL" in self.headers.get("msg_id_alignment", ""):
            self.score += 20.0
            self.reasons.append("Spoofed Message-ID structure detected (Domain mismatch).")

        # 2. زاوية الـ Body والمحتوى
        if self.body.get("hidden_text") == "YES":
            self.score += 20.0
            self.reasons.append("Zero-Font or Hidden HTML obfuscation techniques detected in message body.")
            
        if self.body.get("url_mismatches"):
            self.score += 15.0
            self.reasons.append("Mismatched URL text detected (Display text contradicts actual href link).")

        # 3. زاوية المرفقات
        if self.attachments:
            self.score += 5.0
            for att in self.attachments:
                if att.get("is_double_ext") == "YES":
                    self.score += 10.0
                    self.reasons.append(f"Suspicious double extension found on attachment: [{att['filename']}]")
                if att.get("spoofing_detected") == "YES":
                    self.score += 10.0
                    self.reasons.append(f"Critical Magic Number Mismatch: File type spoofing on [{att['filename']}]")

        self.score = min(self.score, 100.0)

        if self.score >= 60.0:
            verdict = "Malicious"
        elif self.score >= 25.0:
            verdict = "Suspicious"
        else:
            verdict = "Clean"

        return {
            "verdict": verdict,
            "score": f"{self.score}%",
            "triggered_reasons_count": len(self.reasons),
            "reasons": self.reasons
        }
