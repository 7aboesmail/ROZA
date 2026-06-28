import re
import quopri
import base64
from bs4 import BeautifulSoup

class RozaBodyParser:
    def __init__(self, msg_object):
        self.msg = msg_object
        self.body_text = ""
        self.html_content = ""
        self.extracted_urls = []
        self.hidden_text_detected = False
        self.extract_body_parts()

    def extract_body_parts(self):
        """استخراج النصوص والـ HTML مع فك التشفير التلقائي"""
        for part in self.msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))
            
            if "attachment" not in content_disposition:
                if content_type == "text/plain":
                    try:
                        payload = part.get_payload(decode=True)
                        self.body_text += payload.decode(errors='ignore')
                    except:
                        pass
                elif content_type == "text/html":
                    try:
                        payload = part.get_payload(decode=True)
                        self.html_content += payload.decode(errors='ignore')
                    except:
                        pass
        
        # إذا كان الـ Plain Text فارغاً، نقوم باستخلاصه من الـ HTML
        if not self.body_text and self.html_content:
            soup = BeautifulSoup(self.html_content, 'html.parser')
            self.body_text = soup.get_text()

    def inspect_html_obfuscation(self):
        """التفتيش في الـ HTML والـ CSS عن حيل النصوص المخفية (Zero-Font / Hidden Text)"""
        if not self.html_content:
            return {"hidden_text": "NO", "details": "No HTML content to inspect."}

        soup = BeautifulSoup(self.html_content, 'html.parser')
        
        # البحث عن display:none أو font-size:0px أو الألوان المتطابقة مع الخلفية البيضاء
        hidden_patterns = [
            r"display\s*:\s*none",
            r"font-size\s*:\s*0px",
            r"color\s*:\s*(#ffffff|white)"
        ]
        
        for tag in soup.find_all(True):
            style = tag.get('style', '')
            if any(re.search(pattern, style, re.IGNORECASE) for pattern in hidden_patterns):
                self.hidden_text_detected = True
                break
                
        return {
            "hidden_text": "YES" if self.hidden_text_detected else "NO",
            "details": "Suspicious hidden HTML elements/Zero-Font structures found!" if self.hidden_text_detected else "No obvious visual deception styles found."
        }

    def extract_and_defang_urls(self):
        """استخراج الروابط، مقارنتها بالنصوص الظاهرة، وعمل Defang آمن"""
        raw_urls = []
        mismatches = []

        # 1. استخراج الروابط من النص العادي
        re_urls = re.findall(r"https?://[^\s/$.?#].[^\s]*", self.body_text)
        raw_urls.extend(re_urls)

        # 2. استخراج وفحص الروابط من الـ HTML (كشف URL vs Display Text)
        if self.html_content:
            soup = BeautifulSoup(self.html_content, 'html.parser')
            for a_tag in soup.find_all('a', href=True):
                href = a_tag['href']
                display_text = a_tag.get_text().strip()
                raw_urls.append(href)
                
                # كشف التناقض لو النص الظاهر يوحي بموقع سليم والرابط الحقيقي خبيث
                if "http" in display_text and href not in display_text:
                    mismatches.append(f"Text: {display_text} -> Destination: {href}")

        # تنظيف الروابط وعمل Defang
        unique_urls = list(set(raw_urls))
        defanged_list = []
        for url in unique_urls:
            clean_url = url.split('"')[0].split("'")[0]
            defanged = clean_url.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
            defanged_list.append(defanged)

        return {
            "defanged_urls": defanged_list,
            "url_mismatches": mismatches,
            "total_urls": len(defanged_list)
        }
