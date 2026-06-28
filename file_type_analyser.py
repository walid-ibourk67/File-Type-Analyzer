import os
import math
import zipfile

from collections import Counter
import hashlib
from tkinter import Tk
from oletools.olevba import VBA_Parser 
from tkinter.filedialog import askopenfilename

Tk().withdraw()  # Hide main window

def generate_report(findings, risk):
    print(f"\n\nMacro Scan Report:\nRisk level: {risk}\n\nSummary:\nThis Office file contains VBA macros. Some indicators may be suspicious depending on context.\n\nFindings:")
    for i in findings:
        print(f"- {i}")
    print("\n\nAdvice:\n- Do not enable macros unless you fully trust the sender.\n- Open the file in Protected View or a sandbox.\n- Ask the sender to provide a macro-free version if possible.")

def scan_macros(path):
    allowed =[
    ".doc", ".xls", ".ppt",      
    ".docm", ".xlsm", ".pptm",  
    ".docx", ".xlsx", ".pptx" 
    ]
    low_keywords = [
    "VBA Macros",
    "Hex Strings",
    "Base64 Strings"
    ]
    medium_keywords = [
    "AutoOpen",
    "Workbook_Open",
    "Document_Open",
    "AutoExec",
    "CreateObject",
    "WScript.Shell"
    ]
    high_keywords = [
    "Shell",
    "PowerShell",
    "cmd.exe",
    "Exec",
    "URLDownloadToFile",
    "WinHttpRequest",
    "XMLHTTP",
    "ADODB.Stream",
    "CreateProcess",
    "VirtualAlloc",
    "WriteProcessMemory"
    ]
    if os.path.splitext(path)[1].lower() in allowed:
        vbaparser = VBA_Parser(path)
        try:
            if not vbaparser.detect_vba_macros():
                print("[i] No VBA macros detected ✅")
                vbaparser.close()
                return
            print("[!] VBA macros detected ⚠️")
            print("[!] Suspicious keywords found")
            risk = "LOW"
            results = vbaparser.analyze_macros()
            s=[]
            for keyword_type, keyword, desc in results:
                if keyword in medium_keywords and risk!="HIGH":
                    risk = "MEDIUM"
                    s.append(keyword)
                elif keyword in low_keywords and risk!="MEDIUM" and risk!="HIGH":
                    s.append(keyword)
                elif keyword in high_keywords:
                    risk ="HIGH"
                    s.append(keyword)
            try:
                generate_report(s, risk)
                
            except Exception as e:
                print("[!] AI report unavailable.")
                print("Reason:", e)
                print("\nBasic report:")
                print("Risk level:", risk)
                print("Findings:")
                print(results)    
            vbaparser.close()
        except Exception as e:
            print(f"Error : {e}")
            vbaparser.close()
    else:
        print("File extension not allowed.")

#Entropy H=−∑p(x)log2​(p(x))
def calculating_entropy(path):
    with open(path, "rb")as f:
        data=f.read()
    if not data:
        return 0
    bytes_counts=Counter(data)
    total_bytes = len(data)
    entropy=0
    for count in bytes_counts.values():
        p = count/total_bytes
        entropy-= p* math.log2(p)

    return entropy

#Hashing
def calculate_sha256(file_path):
    sha256=hashlib.sha256()
    with open(file_path, "rb")as f:
        chunk = f.read(4096)
        while chunk:
            sha256.update(chunk)
            chunk = f.read(4096)
    return sha256.hexdigest()

#Checking headers
def identify_file(path):
    
    high_entropy_normal = [
        "PNG image",
        "JPG image",
        "PDF",
        "ZIP archive",
        "Excel XLSX file",
        "Word DOCX file",
        "PowerPoint PPTX file",
        "Android APK file",
        "Java JAR file",
        "RAR archive",
        "7-Zip archive",
        "GIF image",
    ]

    ext = {
        ".txt": "Text file",
        ".py": "Python source code",
        ".java": "Java source code",
        ".cpp": "C++ source code",
        ".c": "C source code",
        ".js": "JavaScript source code",
        ".html": "HTML document",
        ".css": "CSS stylesheet",
        ".php": "PHP source code",
        ".sql": "SQL script"
    }

    signatures = {
        b"\x89PNG\r\n\x1a\n": "PNG image",
        b"\xff\xd8\xff": "JPG image",
        b"\x00\x00\x01\x00" : "ICO image",
        b"MZ": "Windows EXE/DLL",
        b"PK\x03\x04": "ZIP / Office / JAR / APK",
        b"%PDF": "PDF",
        b"\x7fELF": "Linux ELF executable",
        b"\xca\xfe\xba\xbe": "Java class file",
        b"Rar!\x1a\x07\x00": "RAR archive",
        b"7z\xbc\xaf\x27\x1c": "7-Zip archive",
        b"GIF87a": "GIF image",
        b"GIF89a": "GIF image",
        b"BM": "BMP image",
        b"\x49\x49\x2A\x00": "TIFF image",
        b"\x4D\x4D\x00\x2A": "TIFF image",
        b"\x49\x44\x33": "MP3",
        b"\x43\x44\x30\x30\x31": "ISO9660",
        b"\x0A\x16\x6F\x72\x67\x2E\x62\x69\x74\x63\x6F\x69\x6E\x2E\x70\x72": "MultiBit Bitcoin wallet file"
    }

    suspicious_text_patterns = [
        "powershell",
        "cmd.exe",
        "curl ",
        "wget ",
        "tvqqaamaaaa",

        "os.system",
        "subprocess",
        "base64.b64decode",

        "child_process",
        "atob(",
        "fromcharcode",

        "shell_exec(",
        "passthru(",
        "base64_decode(",

        "runtime.getruntime().exec",
        "processbuilder",
        "base64.getdecoder",

        "system(",
        "popen(",
        "execl(",
        "execve(",

        "eval(",
        "exec(",
    ]

    with open(path, "rb") as f:
        header = f.read(16)

    hashed_file = calculate_sha256(path)
    extension = os.path.splitext(path)[1].lower()
    entropy = calculating_entropy(path)

    for magic, file_type in signatures.items():
        if header.startswith(magic):

            entropy_type = file_type

            if file_type == "Windows EXE/DLL" and extension not in {".exe","dll",".sys"}:
                print("[!] Windows executable content detected with a misleading extension ⚠️")
                print("[!] The file may be disguised and could execute if explicitly launched or loaded.")
                return

            elif file_type == "Windows EXE/DLL" and extension == ".exe":
                print("[i] Executables can run code. Verify the source before opening.")
                print(f"Magic bytes: {magic}\nFile type : {file_type}\nSHA256: {hashed_file}\nEntropy: {entropy:.2f} / 8.00")
                return

            elif file_type == "ZIP / Office / JAR / APK":
                try:
                    with zipfile.ZipFile(path) as z:
                        names = z.namelist()

                    if "xl/workbook.xml" in names:
                        container_type = "Excel XLSX file"
                    elif "word/document.xml" in names:
                        container_type = "Word DOCX file"
                    elif "ppt/presentation.xml" in names:
                        container_type = "PowerPoint PPTX file"
                    elif "AndroidManifest.xml" in names:
                        container_type = "Android APK file"
                    elif "META-INF/MANIFEST.MF" in names:
                        container_type = "Java JAR file"
                    else:
                        container_type = "ZIP archive"

                    entropy_type = container_type

                    print(f"Magic bytes: {magic}")
                    print(f"File type : {container_type} ✅")
                    print(f"SHA256: {hashed_file}")
                    print(f"Extension: {extension}")
                    print(f"Entropy: {entropy:.2f} / 8.00")

                except zipfile.BadZipFile:
                    print("[!] ZIP magic bytes detected, but file is corrupted or not a valid ZIP.")
                    return

            else:
                print(f"Magic bytes: {magic}")
                print(f"File type : {file_type} ✅")
                print(f"SHA256: {hashed_file}")
                print(f"Extension: {extension}")
                print(f"Entropy: {entropy:.2f} / 8.00")

            if entropy > 7.5:
                if entropy_type in high_entropy_normal:
                    print("[i] High entropy: normal for compressed file types ✅\n")
                    return
                else:
                    print("[!] Suspicious: unusually high entropy ⚠️")
                    print("[!] File may be packed, encrypted, or obfuscated.")
                    return

            return

    if extension in ext:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.readlines()

        if entropy > 7.0:
            for e in suspicious_text_patterns:
                for i in content:
                    if e.lower() in i.lower():
                        print("[!] Suspicious text/source file detected ⚠️")
                        print("[!] Risk level: HIGH")
                        print(f"[!] High entropy + suspicious text pattern found: '{i.strip()}'.")
                        print("[i] This may indicate obfuscated code, encoded payloads, or hidden commands.")
                        print("[i] Do not execute this file unless you trust its source.\n")
                        return

            print("[!] Suspicious: text/source file has unusually high entropy ⚠️")
            return

        for e in suspicious_text_patterns:
            for i in content:
                if e.lower() in i.lower():
                    print("[!] Suspicious patterns detected ⚠️")
                    print("[!] Risk level: MEDIUM")
                    print(f"[i] Reason: suspicious keyword found: '{i.strip()}'.")
                    print("[i] No unusual entropy was detected, which reduces the likelihood of heavy obfuscation.")
                    print("[i] Advice: inspect the code before running it.\n")
                    print(f"File type : {ext[extension]}")
                    print(f"SHA256: {hashed_file}")
                    print(f"Extension: {extension}")
                    print(f"Entropy: {entropy:.2f} / 8.00")
                    return

        print(f"File type : {ext[extension]}")
        print(f"SHA256: {hashed_file}")
        print(f"Extension: {extension}")
        print(f"Entropy: {entropy:.2f} / 8.00\n")
        print("[i] Entropy normal for text/source file ✅\n")
        return

    print("Unknown file type.\n")           

#Sanitizing part
def sanitize(file_path, out_path):
    if not os.path.exists(file_path):
        print(f"[-] Error: File '{file_path}' not found.")
        return
    png_end_marker = b"IEND\xaeB\x60\x82"
    with open(file_path, "rb")as f:
        content = f.read()
    iend_index= content.rfind(png_end_marker)
    if iend_index==-1:
        print("[-] Warning: No valid IEND marker found. This might not be a standard PNG file.")
        return
    cutoff_point = iend_index + len(png_end_marker)
    extra_data_size = len(content) - cutoff_point
    if extra_data_size>0:
        print(f"[!] Warning: Found {extra_data_size} bytes of extra data hidden past the image end!")
        print(f"[*] Extracting only the valid image data up to byte index {cutoff_point}...")
        cleaning_part= content[:cutoff_point]
        with open(out_path, "wb")as f:
            f.write(cleaning_part)
        print(f"[+] Success: Sanitized file saved safely to '{out_path}'.")
    else:
        print("[+] Clean: No overlay or hidden data detected past the IEND marker.")

while True:
    print("======File Type Identifier🛡️ ======")
    print("1) Identify & Analyse file type")
    print("2) Sanitize the PNG file")
    print("3) Analyse Office macros")
    print("4) Exit")
    try:
        choice = int(input("Choose: "))
    except ValueError:
        print("[!] Invalid input. Please type only 1, 2, 3 or 4.\n")
        continue
    while(choice not in (1,2,3,4)):
        print("Invalid choice.")
        choice=int(input("Choose: "))
    if(choice==1):
        try:
            file_path = askopenfilename()
            print("\nSelected file:", file_path)
            identify_file(file_path)
        except Exception as e:
            print(f"Error :{e}")
    if choice == 2:
        try:
            file_path = askopenfilename()
            print("Selected file:", file_path)
            out_path = "cleaned_" + os.path.basename(file_path)
            sanitize(file_path, out_path)
        except Exception as e:
            print(f"Error :{e}")
    if choice ==3:
        try:
            file_path=askopenfilename()
            print("Selected file:", file_path)
            scan_macros(file_path)
        except Exception as e:
            print(f"Error : {e}")
    if choice == 4:
        break

