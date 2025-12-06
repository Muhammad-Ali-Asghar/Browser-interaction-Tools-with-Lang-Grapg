"""
Security Configuration for the Vulnerability Scanner
"""

import os
from typing import Dict, List
from dotenv import load_dotenv

load_dotenv()


class SecurityConfig:
    """Configuration for security scanning"""
    
    # Scanning Configuration
    MAX_CRAWL_DEPTH = int(os.getenv("MAX_CRAWL_DEPTH", "3"))
    MAX_PAGES_TO_SCAN = int(os.getenv("MAX_PAGES_TO_SCAN", "50"))
    MAX_FORMS_TO_TEST = int(os.getenv("MAX_FORMS_TO_TEST", "30"))
    REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "10"))
    ATTACK_TIMEOUT = int(os.getenv("ATTACK_TIMEOUT", "15"))
    
    # Rate Limiting
    REQUEST_DELAY = float(os.getenv("REQUEST_DELAY", "0.5"))
    MAX_CONCURRENT_REQUESTS = int(os.getenv("MAX_CONCURRENT_REQUESTS", "1"))
    
    # Payload Configuration
    MAX_PAYLOADS_PER_TYPE = int(os.getenv("MAX_PAYLOADS_PER_TYPE", "25"))
    ENABLE_BRUTAL_MODE = os.getenv("ENABLE_BRUTAL_MODE", "false").lower() == "true"
    
    # Detection Configuration
    DETECT_SQL_ERRORS = True
    DETECT_XSS_ALERTS = True
    DETECT_COMMAND_OUTPUT = True
    DETECT_PATH_DISCLOSURE = True
    
    # Reporting Configuration
    REPORT_FORMAT = os.getenv("REPORT_FORMAT", "both")  # json, text, pdf, both
    INCLUDE_EVIDENCE = os.getenv("INCLUDE_EVIDENCE", "true").lower() == "true"
    INCLUDE_PAYLOADS = os.getenv("INCLUDE_PAYLOADS", "true").lower() == "true"
    REPORT_DIR = os.getenv("REPORT_DIR", "./reports")
    
    # SQL Error Patterns (for detection)
    SQL_ERROR_PATTERNS: List[str] = [
        "sql syntax",
        "mysql_fetch",
        "mysql_num_rows",
        "mysql_query",
        "pg_query",
        "pg_exec",
        "sqlite_",
        "sqlite3",
        "ORA-",
        "Oracle error",
        "SQL Server",
        "ODBC",
        "DB2 SQL",
        "Sybase",
        "PostgreSQL",
        "Warning: mysql",
        "Warning: pg_",
        "Warning: sqlite",
        "unclosed quotation mark",
        "quoted string not properly terminated",
        "syntax error at or near",
        "unexpected end of SQL",
        "invalid query",
        "SQL command not properly ended",
        "missing expression",
        "SQLSTATE",
        "Dynamic SQL Error",
        "Query failed",
        "expects parameter",
        "mysql_real_escape_string",
        "PDOException",
        "Illuminate\\Database\\QueryException",
    ]
    
    # XSS Detection Patterns (in response)
    XSS_REFLECTION_PATTERNS: List[str] = [
        "<script>",
        "javascript:",
        "onerror=",
        "onload=",
        "onclick=",
        "onmouseover=",
        "onfocus=",
        "<svg",
        "<img src=x",
        "alert(",
        "confirm(",
        "prompt(",
    ]
    
    # Command Injection Patterns (in response)
    COMMAND_OUTPUT_PATTERNS: List[str] = [
        "root:",
        "daemon:",
        "/bin/bash",
        "/bin/sh",
        "uid=",
        "gid=",
        "groups=",
        "Linux version",
        "Windows NT",
        "Directory of",
        "Volume Serial Number",
        "total ",  # ls -la output
        "drwx",    # directory permissions
        "-rwx",    # file permissions
    ]
    
    # Path Traversal Patterns
    PATH_DISCLOSURE_PATTERNS: List[str] = [
        "/etc/passwd",
        "/etc/shadow",
        "root:x:0:0",
        "C:\\Windows",
        "C:\\Users",
        "[boot loader]",
        "[operating systems]",
        "# /etc/fstab",
    ]
    
    # Common directories for enumeration
    COMMON_DIRECTORIES: List[str] = [
        "/admin", "/administrator", "/wp-admin", "/wp-login.php",
        "/login", "/signin", "/auth", "/dashboard", "/panel",
        "/cpanel", "/phpmyadmin", "/adminer", "/phpinfo.php",
        "/config", "/configuration", "/settings", "/setup",
        "/install", "/installation", "/upgrade", "/update",
        "/backup", "/backups", "/old", "/archive", "/temp",
        "/tmp", "/logs", "/log", "/debug", "/test", "/dev",
        "/api", "/rest", "/graphql", "/swagger", "/docs",
        "/robots.txt", "/sitemap.xml", "/.git", "/.env",
        "/.htaccess", "/web.config", "/crossdomain.xml",
        "/clientaccesspolicy.xml", "/server-status", "/server-info",
    ]
    
    # Common files to check
    COMMON_FILES: List[str] = [
        "/.git/config",
        "/.env",
        "/.env.local",
        "/.env.production",
        "/config.php",
        "/config.inc.php",
        "/wp-config.php",
        "/configuration.php",
        "/settings.php",
        "/database.yml",
        "/secrets.yml",
        "/credentials.json",
        "/package.json",
        "/composer.json",
        "/Gemfile",
        "/requirements.txt",
        "/web.config",
        "/applicationHost.config",
    ]
