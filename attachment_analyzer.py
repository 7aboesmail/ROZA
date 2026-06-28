import hashlib
import re

class RozaAttachmentAnalyzer:
    def __init__(self, msg_object):
        self.msg = msg_object
        self.attachments_list = []

    def analyze_attachments(self):
        """تحليل المرفقات، حساب الهاشات والتحقق من الهوية الحقيقية للملف عبر الـ Magic Numbers"""
        for part in self.msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            filename = part.get_filename()

            if "attachment" in content_disposition or filename:
                filename = filename or "Unknown_File"
                file_payload = part.get_payload(decode=True)
                
                if not file_payload:
                    continue

                file_size = len(file_payload)
                
                # 1. حساب الهاشات الثلاثية للمرفق الفعلي
                md5 = hashlib.md5(file_payload).hexdigest().lower()
                sha1 = hashlib.sha1(file_payload).hexdigest().lower()
                sha256 = hashlib.sha256(file_payload).hexdigest().upper()

                # 2. كشف الامتداد المزدوج (Double Extension Detection)
                is_double_ext = "NO"
                if re.search(r"\.[a-zA-Z0-9]+\.[a-zA-Z0-9]+$", filename):
                    is_double_ext = "YES"

                # 3. فحص الـ Magic Numbers (قراءة الـ Hex لـ أول 4 بايتات)
                magic_bytes = file_payload[:4]
                hex_signature = magic_bytes.hex().upper()
                
                detected_type = "Unknown / Data"
                if hex_signature.startswith("4D5A"):
                    detected_type = "Executable (EXE/DLL/SYS)"
                elif hex_signature.startswith("25504446"):
                    detected_type = "PDF Document"
                elif hex_signature.startswith("504B0304"):
                    detected_type = "ZIP Archive or Modern Office Doc (DOCX/XLSX)"
                elif hex_signature.startswith("Rar!") or hex_signature.startswith("52617221"):
                    detected_type = "RAR Archive"
                elif hex_signature.startswith("7B5C727466"):
                    detected_type = "RTF Document"

                # مطابقة الامتداد الظاهري مع النوع الحقيقي المستنتج من البايتات
                extension = filename.split('.')[-1].lower() if '.' in filename else ""
                spoofing_detected = "NO"
                if "Executable" in detected_type and extension not in ["exe", "dll", "scr", "bat", "vbs"]:
                    spoofing_detected = "YES (Executable masquerading as ordinary file!)"

                self.attachments_list.append({
                    "filename": filename,
                    "size": f"{file_size:,} Bytes",
                    "md5": md5,
                    "sha1": sha1,
                    "sha256": sha256,
                    "is_double_ext": is_double_ext,
                    "magic_hex": hex_signature,
                    "real_type": detected_type,
                    "spoofing_detected": spoofing_detected
                })

        return self.attachments_list
