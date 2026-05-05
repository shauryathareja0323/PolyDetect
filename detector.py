"""
Polymorphic Malware Detector
Heuristic-based analysis for Python scripts and PE/EXE files
"""

import math
import re
import struct
import json
import sys
import os
from collections import Counter
from dataclasses import dataclass, asdict
from typing import Optional

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


# ─────────────────────────────────────────────
#  Shared Utilities
# ─────────────────────────────────────────────

def calculate_entropy(data: bytes) -> float:
    """Shannon entropy – high entropy = compressed/encrypted/polymorphic code."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


# ─────────────────────────────────────────────
#  Heuristic Result
# ─────────────────────────────────────────────

@dataclass
class HeuristicHit:
    name: str
    description: str
    severity: str          # low / medium / high / critical
    score: int             # contribution to total score


@dataclass
class DetectionReport:
    file_name: str
    file_type: str
    file_size: int
    entropy: float
    total_score: int
    verdict: str           # clean / suspicious / likely_malware / malware
    confidence: int        # 0-100
    hits: list[dict]
    summary: str


# ─────────────────────────────────────────────
#  Python Script Analyser
# ─────────────────────────────────────────────

PYTHON_HEURISTICS = [
    # (pattern, name, description, severity, score)
    (r'\bexec\s*\(', "exec() call", "Executes dynamic code strings – classic polymorphic vector", "high", 20),
    (r'\beval\s*\(', "eval() call", "Evaluates dynamic expressions – frequently abused by malware", "high", 20),
    (r'\bcompile\s*\(', "compile() call", "Compiles code at runtime – used in metamorphic engines", "medium", 15),
    (r'\b__import__\s*\(', "Dynamic import", "Imports modules by name string – evasion technique", "medium", 15),
    (r'base64\s*\.b64decode|base64\s*\.decodebytes', "Base64 decoding", "Decodes hidden payload at runtime", "high", 20),
    (r'zlib\.decompress|gzip\.decompress|lzma\.decompress', "Decompression", "Decompresses embedded payload", "high", 18),
    (r'marshal\.loads', "Marshal deserialization", "Deserializes bytecode – common in obfuscated scripts", "high", 22),
    (r'pickle\.loads|pickle\.load\b', "Pickle deserialization", "Arbitrary code execution via pickle", "critical", 30),
    (r'subprocess\.(Popen|call|run|check_output)', "Subprocess execution", "Spawns system processes", "medium", 12),
    (r'os\.(system|popen|execv|execve|execvp)\s*\(', "OS execution", "Executes shell commands directly", "medium", 14),
    (r'socket\.socket|import\s+socket', "Network socket", "Opens raw network connections", "medium", 10),
    (r'urllib\.request|requests\.(get|post)|http\.client', "HTTP request", "Makes outbound network calls", "low", 8),
    (r'ctypes\.(windll|cdll|CDLL|WinDLL)', "ctypes Windows API", "Calls low-level Windows APIs – memory injection risk", "high", 22),
    (r'mmap\.mmap', "Memory mapping", "Maps memory regions – shellcode injection technique", "high", 20),
    (r'(\\x[0-9a-fA-F]{2}){8,}', "Hex shellcode string", "Long hex-escaped byte sequence resembling shellcode", "critical", 35),
    (r'lambda.*lambda.*lambda', "Nested lambdas", "Deeply nested lambdas used to obfuscate logic", "medium", 10),
    (r'chr\s*\(\s*\d+\s*\)\s*\+', "chr() string building", "Builds strings character-by-character to evade detection", "high", 18),
    (r'(ROT13|rot_13|codecs\.decode.*rot)', "ROT13 encoding", "Uses ROT13 to hide string literals", "medium", 12),
    (r'globals\(\)\s*\[|locals\(\)\s*\[', "Dynamic globals access", "Accesses variables by computed name – obfuscation indicator", "medium", 12),
    (r'__builtins__\[|getattr\s*\(\s*__builtins__', "Builtin hijacking", "Accesses builtins via dictionary to bypass static analysis", "high", 20),
]


def analyse_python(content: bytes, file_name: str) -> DetectionReport:
    try:
        text = content.decode("utf-8", errors="replace")
    except Exception:
        text = content.decode("latin-1", errors="replace")

    entropy = calculate_entropy(content)
    hits = []
    total_score = 0

    # Entropy heuristic
    if entropy > 5.5:
        h = HeuristicHit("High entropy", f"Entropy = {entropy:.2f} (>5.5) – suggests encrypted/compressed payload",
                          "high" if entropy < 6.5 else "critical", 20 if entropy < 6.5 else 35)
        hits.append(h)
        total_score += h.score

    # Pattern heuristics
    for pattern, name, desc, severity, score in PYTHON_HEURISTICS:
        if re.search(pattern, text):
            h = HeuristicHit(name, desc, severity, score)
            hits.append(h)
            total_score += score

    # Obfuscation ratio: ratio of non-ASCII to total
    non_ascii = sum(1 for c in text if ord(c) > 127)
    if len(text) > 0 and non_ascii / len(text) > 0.05:
        h = HeuristicHit("High non-ASCII ratio",
                          f"{non_ascii / len(text) * 100:.1f}% non-ASCII characters – possible obfuscated payload",
                          "medium", 15)
        hits.append(h)
        total_score += h.score

    # Very long single lines (obfuscated one-liners)
    # Only counts the first offending line to avoid score inflation
    for line in text.splitlines():
        if len(line) > 500:
            h = HeuristicHit("Abnormally long line",
                              f"Line of {len(line)} chars found – typical of obfuscated one-liner payloads",
                              "high", 18)
            hits.append(h)
            total_score += h.score
            break  # count once

    return _build_report(file_name, "Python Script (.py)", len(content), entropy, total_score, hits)


# ─────────────────────────────────────────────
#  PE / EXE Analyser
# ─────────────────────────────────────────────

PE_SUSPICIOUS_IMPORTS = {
    "VirtualAlloc": ("Memory allocation", "Allocates executable memory – shellcode staging", "high", 18),
    "VirtualAllocEx": ("Remote memory allocation", "Allocates memory in another process – injection", "critical", 28),
    "WriteProcessMemory": ("Process memory write", "Writes into another process – injection indicator", "critical", 30),
    "CreateRemoteThread": ("Remote thread creation", "Creates thread in foreign process – classic injection", "critical", 30),
    "SetWindowsHookEx": ("Windows hook", "Installs system-wide hook – keylogger/spyware pattern", "high", 22),
    "RegSetValueEx": ("Registry write", "Writes registry values – persistence mechanism", "medium", 12),
    "RegCreateKeyEx": ("Registry key creation", "Creates registry keys – persistence mechanism", "medium", 10),
    "OpenProcess": ("Process access", "Opens handle to another process", "medium", 12),
    "LoadLibraryA": ("Dynamic library load", "Loads DLL at runtime – evasion technique", "medium", 10),
    "GetProcAddress": ("Dynamic API resolution", "Resolves API addresses at runtime – anti-static-analysis", "high", 18),
    "IsDebuggerPresent": ("Anti-debug check", "Detects debugger presence – evasion", "high", 20),
    "CheckRemoteDebuggerPresent": ("Anti-debug check", "Detects remote debugger – evasion", "high", 20),
    "NtQueryInformationProcess": ("Anti-debug/VM", "Queries process info – often used for VM/sandbox detection", "high", 18),
    "CryptEncrypt": ("Encryption", "Uses Windows crypto API – payload encryption", "medium", 12),
    "URLDownloadToFile": ("Download", "Downloads file from internet – dropper pattern", "high", 22),
    "WinExec": ("Shell execution", "Executes commands – dropper/loader behavior", "high", 18),
    "ShellExecuteA": ("Shell execution", "Launches programs/URLs via shell", "medium", 12),
}

KNOWN_PACKER_SIGNATURES = [
    (b"UPX0", "UPX packer", "UPX section header detected – binary is packed/compressed", "high", 25),
    (b"UPX1", "UPX packer", "UPX packed section detected", "high", 25),
    (b".MPRESS1", "MPRESS packer", "MPRESS packer signature found", "high", 22),
    (b"PECompact", "PECompact packer", "PECompact signature found", "high", 22),
    (b"ASPack", "ASPack packer", "ASPack signature found", "high", 20),
    (b"Armadillo", "Armadillo protector", "Armadillo protection detected", "high", 20),
    (b"PETITE", "Petite packer", "Petite packer signature", "high", 20),
]


def analyse_pe(content: bytes, file_name: str) -> DetectionReport:
    hits = []
    total_score = 0

    # Check MZ header
    if len(content) < 64 or content[:2] != b"MZ":
        return DetectionReport(
            file_name=file_name,
            file_type="PE/EXE (Windows Binary)",
            file_size=len(content),
            entropy=calculate_entropy(content),
            total_score=0,
            verdict="clean",
            confidence=0,
            hits=[],
            summary="File does not have a valid PE/MZ header. Cannot analyse as PE."
        )

    entropy = calculate_entropy(content)

    # Overall entropy
    if entropy > 6.5:
        h = HeuristicHit("Very high PE entropy",
                          f"Entropy = {entropy:.2f} – strongly suggests packed/encrypted binary",
                          "critical", 35)
        hits.append(h)
        total_score += h.score
    elif entropy > 5.8:
        h = HeuristicHit("High PE entropy",
                          f"Entropy = {entropy:.2f} – may be packed or contains compressed resources",
                          "high", 20)
        hits.append(h)
        total_score += h.score

    # Packer signatures
    for sig, name, desc, severity, score in KNOWN_PACKER_SIGNATURES:
        if sig in content:
            h = HeuristicHit(name, desc, severity, score)
            hits.append(h)
            total_score += score

    # Suspicious imports (scan raw bytes for import name strings)
    for api_name, (name, desc, severity, score) in PE_SUSPICIOUS_IMPORTS.items():
        if api_name.encode() in content:
            h = HeuristicHit(f"Import: {api_name}", desc, severity, score)
            hits.append(h)
            total_score += score

    # Suspicious strings
    suspicious_strings = [
        (b"cmd.exe", "cmd.exe string", "References Windows command interpreter", "medium", 10),
        (b"powershell", "PowerShell string", "References PowerShell – often used in staged attacks", "high", 18),
        (b"http://", "HTTP URL", "Contains hardcoded HTTP URL – C2 or dropper indicator", "medium", 10),
        (b"https://", "HTTPS URL", "Contains hardcoded HTTPS URL", "medium", 8),
        (b"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
         "Autorun registry key", "Hardcoded autorun registry path – persistence", "high", 20),
        (b"payload", "Payload string", "'payload' string literal found in binary", "low", 5),
        (b"shellcode", "Shellcode string", "'shellcode' string literal found in binary", "critical", 25),
        (b"inject", "Inject string", "'inject' string found – possible injection code", "high", 15),
    ]
    for sig, name, desc, severity, score in suspicious_strings:
        if sig.lower() in content.lower():
            h = HeuristicHit(name, desc, severity, score)
            hits.append(h)
            total_score += score

    # Section entropy analysis (parse section table)
    try:
        e_lfanew = struct.unpack_from("<I", content, 0x3C)[0]
        if e_lfanew + 4 < len(content) and content[e_lfanew:e_lfanew+4] == b"PE\x00\x00":
            num_sections = struct.unpack_from("<H", content, e_lfanew + 6)[0]
            section_offset = e_lfanew + 24 + struct.unpack_from("<H", content, e_lfanew + 20)[0]
            for i in range(min(num_sections, 16)):
                off = section_offset + i * 40
                if off + 40 > len(content):
                    break
                sec_name = content[off:off+8].rstrip(b"\x00").decode("latin-1", errors="replace")
                raw_size = struct.unpack_from("<I", content, off + 16)[0]
                raw_ptr = struct.unpack_from("<I", content, off + 20)[0]
                if raw_ptr and raw_size and raw_ptr + raw_size <= len(content):
                    sec_data = content[raw_ptr:raw_ptr + raw_size]
                    sec_entropy = calculate_entropy(sec_data)
                    if sec_entropy > 7.0:
                        h = HeuristicHit(
                            f"High-entropy section: {sec_name}",
                            f"Section '{sec_name}' entropy = {sec_entropy:.2f} – encrypted/packed section",
                            "critical", 30)
                        hits.append(h)
                        total_score += h.score
    except Exception:
        pass  # PE parsing best-effort

    return _build_report(file_name, "PE/EXE (Windows Binary)", len(content), entropy, total_score, hits)


# ─────────────────────────────────────────────
#  Shared Dispatch
# ─────────────────────────────────────────────

def dispatch_analyse(content: bytes, file_name: str) -> DetectionReport:
    """Single entry point for routing content to the right analyser."""
    ext = os.path.splitext(file_name)[1].lower()

    if ext == ".py":
        return analyse_python(content, file_name)
    elif ext in (".exe", ".dll", ".bin", ".com"):
        return analyse_pe(content, file_name)
    elif content[:2] == b"MZ":
        return analyse_pe(content, file_name)
    else:
        report = analyse_python(content, file_name)
        report.file_type = f"Unknown ({ext or 'no extension'})"
        return report


# ─────────────────────────────────────────────
#  Verdict Builder
# ─────────────────────────────────────────────

def _build_report(file_name, file_type, file_size, entropy, total_score, hits) -> DetectionReport:
    if total_score >= 80:
        verdict = "malware"
        confidence = min(99, 70 + (total_score - 80) // 3)
        summary = "HIGH RISK — Multiple strong polymorphic/malicious indicators detected. Do not execute."
    elif total_score >= 45:
        verdict = "likely_malware"
        confidence = min(85, 55 + (total_score - 45))
        summary = "SUSPICIOUS — Several heuristic indicators triggered. Treat with caution."
    elif total_score >= 20:
        verdict = "suspicious"
        # Fixed: grows meaningfully within this band (was 35 + total_score, hitting ceiling too early)
        confidence = min(65, 35 + (total_score - 20))
        summary = "POSSIBLY SUSPICIOUS — Some indicators found. Manual review recommended."
    else:
        verdict = "clean"
        confidence = max(40, 90 - total_score * 3)
        summary = "LOW RISK — Few or no heuristic indicators detected."

    return DetectionReport(
        file_name=file_name,
        file_type=file_type,
        file_size=file_size,
        entropy=round(entropy, 4),
        total_score=total_score,
        verdict=verdict,
        confidence=confidence,
        hits=[asdict(h) for h in hits],
        summary=summary
    )


# ─────────────────────────────────────────────
#  Entry Point
# ─────────────────────────────────────────────

def analyse_file(path: str) -> dict:
    with open(path, "rb") as f:
        content = f.read()

    if len(content) > MAX_FILE_SIZE:
        raise ValueError(f"File exceeds maximum allowed size of {MAX_FILE_SIZE // (1024*1024)} MB.")

    file_name = os.path.basename(path)
    return asdict(dispatch_analyse(content, file_name))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python detector.py <file_path>")
        sys.exit(1)
    result = analyse_file(sys.argv[1])
    print(json.dumps(result, indent=2))
