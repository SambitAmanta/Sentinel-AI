"""Curated security mitigation guidelines and remediation patterns for CWE classes."""
from typing import List, Dict, Any

CWE_KNOWLEDGE_DOCS: List[Dict[str, Any]] = [
    {
        "id": "cwe-89-sqlite",
        "cwe_id": "CWE-89",
        "title": "SQL Injection Prevention in SQLite",
        "text": """Rule for CWE-89 (SQLite): Replace f-strings, %, or .format() in SQL queries with a plain parameterized string using '?' placeholders (e.g. "WHERE col = ?") and pass parameter values as a tuple to cursor.execute(sql, params). Preserve LIMIT, OFFSET, LIKE, and ORDER BY clauses.""",
        "metadata": {"cwe_id": "CWE-89", "category": "injection", "driver": "sqlite3"}
    },
    {
        "id": "cwe-89-relational",
        "cwe_id": "CWE-89",
        "title": "SQL Injection Prevention in Relational Databases (PostgreSQL / MySQL)",
        "text": """Rule for CWE-89 (PostgreSQL / MySQL): Replace raw string interpolation in SQL queries with '%s' placeholders and pass parameters as a tuple in cursor.execute(sql, (param,)).""",
        "metadata": {"cwe_id": "CWE-89", "category": "injection", "driver": "psycopg2"}
    },
    {
        "id": "cwe-78-command-injection",
        "cwe_id": "CWE-78",
        "title": "OS Command Injection Prevention",
        "text": """Rule for CWE-78 (Subprocess Command Injection): Remove shell=True (or set shell=False) and pass the executable and its existing variables as a list of string arguments to subprocess.run([...], shell=False). Preserve return format, prefixes, and variable names from the original code.""",
        "metadata": {"cwe_id": "CWE-78", "category": "injection", "driver": "subprocess"}
    },
    {
        "id": "cwe-22-path-traversal",
        "cwe_id": "CWE-22",
        "title": "Path Traversal & Zip Slip File Security",
        "text": """Rule for CWE-22 (Path Traversal / Zip Slip): Resolve paths with pathlib.Path(...).resolve() and verify containment inside the base directory using target.is_relative_to(base_dir.resolve()). Raise ValueError/PermissionError on escape while allowing valid nested subdirectories inside base_dir.""",
        "metadata": {"cwe_id": "CWE-22", "category": "file_security", "driver": "pathlib"}
    },
    {
        "id": "cwe-502-deserialization",
        "cwe_id": "CWE-502",
        "title": "Insecure Deserialization (Pickle / YAML)",
        "text": """Rule for CWE-502 (Insecure Deserialization): Replace pickle.loads/load with json.loads/dumps, and replace yaml.load(...) with yaml.safe_load(...) or Loader=yaml.SafeLoader.""",
        "metadata": {"cwe_id": "CWE-502", "category": "deserialization", "driver": "json_yaml"}
    },
    {
        "id": "cwe-918-ssrf",
        "cwe_id": "CWE-918",
        "title": "Server-Side Request Forgery (SSRF) Prevention",
        "text": """Rule for CWE-918 (SSRF): Parse URLs with urllib.parse.urlparse(), allow only 'http'/'https' schemes, and block localhost, 127.0.0.1, 169.254.169.254, and private IP ranges via ipaddress before making HTTP requests.""",
        "metadata": {"cwe_id": "CWE-918", "category": "network", "driver": "urllib"}
    },
    {
        "id": "cwe-327-crypto",
        "cwe_id": "CWE-327",
        "title": "Broken Cryptographic Algorithm Upgrade",
        "text": """Rule for CWE-327 (Weak Hash): Replace hashlib.md5(...) or hashlib.sha1(...) with hashlib.sha256(...), keeping existing encoding and .hexdigest() call contracts.""",
        "metadata": {"cwe_id": "CWE-327", "category": "cryptography", "driver": "hashlib"}
    },
    {
        "id": "cwe-798-secrets",
        "cwe_id": "CWE-798",
        "title": "Hardcoded Credentials and Secret Keys",
        "text": """Rule for CWE-798 (Hardcoded Credentials): Replace literal passwords/secrets with os.getenv("ENV_VAR_NAME") or os.environ.get("ENV_VAR_NAME"); never keep the hardcoded secret string as a fallback default.""",
        "metadata": {"cwe_id": "CWE-798", "category": "credentials", "driver": "os"}
    },
    {
        "id": "cwe-1333-redos",
        "cwe_id": "CWE-1333",
        "title": "Regular Expression Denial of Service (ReDoS)",
        "text": """Rule for CWE-1333 (ReDoS): Eliminate nested or ambiguous quantifiers such as (a+)+ and enforce linear bounded character classes or input length bounds.""",
        "metadata": {"cwe_id": "CWE-1333", "category": "dos", "driver": "re"}
    },
    {
        "id": "cwe-79-xss",
        "cwe_id": "CWE-79",
        "title": "Cross-Site Scripting (XSS) HTML Escaping",
        "text": """Rule for CWE-79 (Reflected/Stored XSS): Escape all user-controlled values interpolated into HTML strings with html.escape(value, quote=True) while preserving surrounding HTML markup.""",
        "metadata": {"cwe_id": "CWE-79", "category": "xss", "driver": "html"}
    },
]
