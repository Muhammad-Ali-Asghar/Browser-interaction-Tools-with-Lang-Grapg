"""
SQLMap Integration for Browser Security Scanner
Provides SQLMap CLI wrapper as tools for the AI agent
"""

import os
import subprocess
import tempfile
import time
import re
import signal
from typing import Dict, Any, List, Optional, Tuple, Type
from dataclasses import dataclass, asdict
from datetime import datetime
import logging
import asyncio

from pydantic import BaseModel, Field
from langchain_core.tools import BaseTool

logger = logging.getLogger(__name__)

# SQLMap binary path - auto-detect or use environment variable
SQLMAP_PATH = os.getenv("SQLMAP_PATH", "/usr/bin/sqlmap")


@dataclass
class SQLMapScanResult:
    """Result from a SQLMap scan"""
    target_url: str
    vulnerable: bool
    injection_type: Optional[str]
    dbms: Optional[str]
    payloads: List[str]
    databases: List[str]
    tables: Dict[str, List[str]]
    columns: Dict[str, Dict[str, List[str]]]
    data_dumped: Dict[str, Any]
    raw_output: str
    error: Optional[str]
    scan_duration: float
    timestamp: str
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SQLMapClient:
    """
    SQLMap CLI Client - wraps sqlmap for use by the AI agent
    """
    
    def __init__(self, sqlmap_path: str = SQLMAP_PATH, timeout: int = 300):
        self.sqlmap_path = sqlmap_path
        self.timeout = timeout
        self.output_dir = tempfile.mkdtemp(prefix="sqlmap_")
        self._validated = False
        
    def is_available(self) -> bool:
        """Check if SQLMap is available"""
        try:
            result = subprocess.run(
                [self.sqlmap_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
    
    def validate(self) -> bool:
        """Validate sqlmap is available and working"""
        if self._validated:
            return True
            
        try:
            result = subprocess.run(
                [self.sqlmap_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode == 0:
                version = result.stdout.strip()
                logger.info(f"SQLMap validated: {version}")
                self._validated = True
                return True
            else:
                logger.error(f"SQLMap validation failed: {result.stderr}")
                return False
        except FileNotFoundError:
            logger.error(f"SQLMap not found at {self.sqlmap_path}")
            return False
        except subprocess.TimeoutExpired:
            logger.error("SQLMap validation timed out")
            return False
    
    def _run_sqlmap(self, args: List[str], timeout: Optional[int] = None) -> Tuple[str, str, int]:
        """Execute sqlmap with given arguments"""
        timeout = timeout or self.timeout
        
        # Add common options
        enhanced_args = args + [
            "--batch",  # Non-interactive mode
            "--output-dir", self.output_dir,
            "--random-agent",
            "--threads", "4",
        ]
        
        cmd = [self.sqlmap_path] + enhanced_args
        logger.info(f"Running SQLMap: {' '.join(cmd[:10])}...")
        
        try:
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=os.setsid
            )
            
            stdout, stderr = process.communicate(timeout=timeout)
            logger.info(f"SQLMap completed with exit code: {process.returncode}")
            
            return stdout, stderr, process.returncode
            
        except subprocess.TimeoutExpired:
            logger.error(f"SQLMap scan timed out after {timeout}s")
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            return "", "Scan timed out", -1
        except Exception as e:
            logger.error(f"SQLMap execution error: {str(e)}")
            return "", str(e), -1
    
    def _parse_injection_results(self, output: str) -> Dict[str, Any]:
        """Parse sqlmap output for injection results"""
        results = {
            "vulnerable": False,
            "injection_type": None,
            "dbms": None,
            "payloads": [],
            "parameters": []
        }
        
        # Check for vulnerability detection
        if "is vulnerable" in output.lower() or "injectable" in output.lower():
            results["vulnerable"] = True
        
        # Extract injection type
        type_match = re.search(r"Type: ([\w\s-]+)", output)
        if type_match:
            results["injection_type"] = type_match.group(1).strip()
        
        # Extract payloads
        payload_matches = re.findall(r"Payload: (.+)", output)
        results["payloads"] = payload_matches
        
        # Extract DBMS
        dbms_match = re.search(r"back-end DBMS: ([\w\s]+)", output)
        if dbms_match:
            results["dbms"] = dbms_match.group(1).strip()
        
        # Alternative DBMS detection
        if not results["dbms"]:
            for dbms in ["MySQL", "PostgreSQL", "SQLite", "Microsoft SQL Server", "Oracle", "MariaDB"]:
                if dbms.lower() in output.lower():
                    results["dbms"] = dbms
                    break
        
        return results
    
    def _parse_databases(self, output: str) -> List[str]:
        """Parse database names from sqlmap output"""
        databases = []
        
        # Look for database listing
        db_matches = re.findall(r"\[\*\]\s+(\w+)", output)
        databases.extend(db_matches)
        
        # Alternative pattern
        alt_dbs = re.findall(r"Database: (\w+)", output)
        databases.extend(alt_dbs)
        
        return list(set(databases))
    
    def _parse_tables(self, output: str, database: str) -> List[str]:
        """Parse table names from sqlmap output"""
        tables = []
        
        # Look for table listing
        table_matches = re.findall(r"\[\*\]\s+(\w+)", output)
        tables.extend(table_matches)
        
        return list(set(tables))
    
    def scan_url(self, url: str, data: Optional[str] = None,
                 cookie: Optional[str] = None, level: int = 2,
                 risk: int = 1, technique: str = "BEUSTQ",
                 timeout: Optional[int] = None) -> SQLMapScanResult:
        """
        Scan a URL for SQL injection vulnerabilities
        """
        start_time = time.time()
        
        args = [
            "-u", url,
            "--level", str(level),
            "--risk", str(risk),
            "--technique", technique,
        ]
        
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args, timeout)
        
        # Parse results
        injection_results = self._parse_injection_results(stdout)
        duration = time.time() - start_time
        
        return SQLMapScanResult(
            target_url=url,
            vulnerable=injection_results["vulnerable"],
            injection_type=injection_results["injection_type"],
            dbms=injection_results["dbms"],
            payloads=injection_results["payloads"],
            databases=[],
            tables={},
            columns={},
            data_dumped={},
            raw_output=stdout[:5000] if len(stdout) > 5000 else stdout,
            error=stderr if returncode != 0 else None,
            scan_duration=duration,
            timestamp=datetime.now().isoformat()
        )
    
    def enumerate_databases(self, url: str, data: Optional[str] = None,
                           cookie: Optional[str] = None) -> List[str]:
        """Enumerate databases on a vulnerable target"""
        args = ["-u", url, "--dbs"]
        
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args)
        return self._parse_databases(stdout)
    
    def enumerate_tables(self, url: str, database: str,
                        data: Optional[str] = None,
                        cookie: Optional[str] = None) -> List[str]:
        """Enumerate tables in a specific database"""
        args = ["-u", url, "-D", database, "--tables"]
        
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args)
        return self._parse_tables(stdout, database)
    
    def enumerate_columns(self, url: str, database: str, table: str,
                         data: Optional[str] = None,
                         cookie: Optional[str] = None) -> List[Dict[str, str]]:
        """Enumerate columns in a specific table"""
        args = ["-u", url, "-D", database, "-T", table, "--columns"]
        
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args)
        
        columns = []
        col_matches = re.findall(r"\[\*\]\s+(\w+)\s*(?:\((\w+)\))?", stdout)
        for match in col_matches:
            columns.append({"name": match[0], "type": match[1] if len(match) > 1 else "unknown"})
        
        return columns
    
    def dump_table(self, url: str, database: str, table: str,
                   columns: Optional[List[str]] = None,
                   data: Optional[str] = None,
                   cookie: Optional[str] = None,
                   limit: int = 10) -> Dict[str, Any]:
        """Dump data from a table (limited rows for safety)"""
        args = [
            "-u", url,
            "-D", database,
            "-T", table,
            "--dump",
            "--stop", str(limit)
        ]
        
        if columns:
            args.extend(["-C", ",".join(columns)])
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args)
        
        return {
            "database": database,
            "table": table,
            "raw_output": stdout[:3000],
            "success": returncode == 0
        }
    
    def detect_waf(self, url: str) -> Dict[str, Any]:
        """Detect if target has Web Application Firewall"""
        args = ["-u", url, "--identify-waf"]
        
        stdout, stderr, returncode = self._run_sqlmap(args, timeout=60)
        
        result = {
            "waf_detected": False,
            "waf_name": None,
            "raw_output": stdout[:1000]
        }
        
        if "waf" in stdout.lower() or "firewall" in stdout.lower():
            result["waf_detected"] = True
            waf_match = re.search(r"identified\s+['\"]?(.+?)['\"]?\s+waf", stdout, re.IGNORECASE)
            if waf_match:
                result["waf_name"] = waf_match.group(1)
        
        return result
    
    def get_current_user(self, url: str, data: Optional[str] = None,
                        cookie: Optional[str] = None) -> Optional[str]:
        """Get current database user"""
        args = ["-u", url, "--current-user"]
        
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args)
        
        user_match = re.search(r"current user:\s+['\"]?(\w+)['\"]?", stdout, re.IGNORECASE)
        return user_match.group(1) if user_match else None
    
    def get_current_database(self, url: str, data: Optional[str] = None,
                            cookie: Optional[str] = None) -> Optional[str]:
        """Get current database name"""
        args = ["-u", url, "--current-db"]
        
        if data:
            args.extend(["--data", data])
        if cookie:
            args.extend(["--cookie", cookie])
        
        stdout, stderr, returncode = self._run_sqlmap(args)
        
        db_match = re.search(r"current database:\s+['\"]?(\w+)['\"]?", stdout, re.IGNORECASE)
        return db_match.group(1) if db_match else None


# Global client instance
_sqlmap_client: Optional[SQLMapClient] = None


def get_sqlmap_client() -> SQLMapClient:
    """Get or create SQLMap client instance"""
    global _sqlmap_client
    if _sqlmap_client is None:
        _sqlmap_client = SQLMapClient()
    return _sqlmap_client


# ============== Input Schemas ==============

class SQLMapScanInput(BaseModel):
    url: str = Field(description="Target URL with parameter to test, e.g., http://target.com/page?id=1")
    data: Optional[str] = Field(default=None, description="POST data if testing POST parameters")
    cookie: Optional[str] = Field(default=None, description="Session cookie if authentication needed")
    level: int = Field(default=2, description="Test level 1-5 (higher = more thorough)")
    risk: int = Field(default=1, description="Risk level 1-3 (higher = more aggressive)")


class SQLMapEnumDBInput(BaseModel):
    url: str = Field(description="Target URL (must be confirmed vulnerable)")
    data: Optional[str] = Field(default=None, description="POST data if applicable")
    cookie: Optional[str] = Field(default=None, description="Session cookie if needed")


class SQLMapEnumTablesInput(BaseModel):
    url: str = Field(description="Target URL")
    database: str = Field(description="Database name to enumerate tables from")
    data: Optional[str] = Field(default=None, description="POST data if applicable")
    cookie: Optional[str] = Field(default=None, description="Session cookie if needed")


class SQLMapEnumColumnsInput(BaseModel):
    url: str = Field(description="Target URL")
    database: str = Field(description="Database name")
    table: str = Field(description="Table name to enumerate columns from")
    cookie: Optional[str] = Field(default=None, description="Session cookie if needed")


class SQLMapDumpInput(BaseModel):
    url: str = Field(description="Target URL")
    database: str = Field(description="Database name")
    table: str = Field(description="Table name to dump")
    columns: Optional[List[str]] = Field(default=None, description="Specific columns to dump")
    limit: int = Field(default=10, description="Maximum rows to dump (for safety)")
    cookie: Optional[str] = Field(default=None, description="Session cookie if needed")


class WAFDetectInput(BaseModel):
    url: str = Field(description="Target URL to check for WAF")


# ============== SQLMap Tools ==============

class SQLMapScanTool(BaseTool):
    name: str = "sqlmap_scan"
    description: str = """Scan a URL for SQL injection using SQLMap.
    This is a professional-grade SQL injection scanner that tests various injection techniques.
    Use this for thorough SQL injection testing after finding potential injection points.
    
    Techniques tested: Boolean-based, Error-based, Union-based, Stacked queries, Time-based blind.
    
    ⚠️ Requires SQLMap to be installed (apt install sqlmap)"""
    args_schema: Type[BaseModel] = SQLMapScanInput
    
    def _run(self, url: str, data: Optional[str] = None, cookie: Optional[str] = None,
             level: int = 2, risk: int = 1) -> str:
        client = get_sqlmap_client()
        
        if not client.is_available():
            return "❌ SQLMap is not installed. Install with: sudo apt install sqlmap"
        
        if not client.validate():
            return "❌ SQLMap validation failed. Check installation."
        
        result = client.scan_url(url=url, data=data, cookie=cookie, level=level, risk=risk)
        
        output = f"""
🔍 SQLMap Scan Results
{'='*50}
Target: {result.target_url}
Vulnerable: {'🚨 YES - SQL INJECTION DETECTED!' if result.vulnerable else '✅ No vulnerabilities found'}
DBMS: {result.dbms or 'Not determined'}
Injection Type: {result.injection_type or 'N/A'}
Payloads Found: {len(result.payloads)}
Scan Duration: {result.scan_duration:.1f} seconds
"""
        
        if result.payloads:
            output += "\n📝 Successful Payloads:\n"
            for payload in result.payloads[:5]:
                output += f"  • {payload[:100]}\n"
        
        if result.error:
            output += f"\n⚠️ Errors: {result.error[:200]}"
        
        return output
    
    async def _arun(self, url: str, data: Optional[str] = None, cookie: Optional[str] = None,
                    level: int = 2, risk: int = 1) -> str:
        return self._run(url, data, cookie, level, risk)


class SQLMapEnumDatabasesTool(BaseTool):
    name: str = "sqlmap_enumerate_databases"
    description: str = """Enumerate all databases on a SQL injection vulnerable target.
    Use this AFTER confirming SQL injection to discover what databases exist.
    
    ⚠️ Only use on confirmed vulnerable targets."""
    args_schema: Type[BaseModel] = SQLMapEnumDBInput
    
    def _run(self, url: str, data: Optional[str] = None, cookie: Optional[str] = None) -> str:
        client = get_sqlmap_client()
        
        if not client.is_available():
            return "❌ SQLMap is not installed."
        
        databases = client.enumerate_databases(url=url, data=data, cookie=cookie)
        
        if databases:
            output = f"📂 Databases Found ({len(databases)}):\n"
            for db in databases:
                output += f"  • {db}\n"
            output += "\n💡 Use sqlmap_enumerate_tables to explore a database."
        else:
            output = "❌ No databases found or enumeration failed."
        
        return output
    
    async def _arun(self, url: str, data: Optional[str] = None, cookie: Optional[str] = None) -> str:
        return self._run(url, data, cookie)


class SQLMapEnumTablesTool(BaseTool):
    name: str = "sqlmap_enumerate_tables"
    description: str = """Enumerate tables in a specific database.
    Use after discovering databases to find what tables exist."""
    args_schema: Type[BaseModel] = SQLMapEnumTablesInput
    
    def _run(self, url: str, database: str, data: Optional[str] = None, 
             cookie: Optional[str] = None) -> str:
        client = get_sqlmap_client()
        
        if not client.is_available():
            return "❌ SQLMap is not installed."
        
        tables = client.enumerate_tables(url=url, database=database, data=data, cookie=cookie)
        
        if tables:
            output = f"📋 Tables in '{database}' ({len(tables)}):\n"
            for table in tables:
                output += f"  • {table}\n"
            output += "\n💡 Use sqlmap_enumerate_columns to see table structure."
        else:
            output = f"❌ No tables found in database '{database}'."
        
        return output
    
    async def _arun(self, url: str, database: str, data: Optional[str] = None,
                    cookie: Optional[str] = None) -> str:
        return self._run(url, database, data, cookie)


class SQLMapEnumColumnsTool(BaseTool):
    name: str = "sqlmap_enumerate_columns"
    description: str = """Enumerate columns in a specific table.
    Shows column names and types in a database table."""
    args_schema: Type[BaseModel] = SQLMapEnumColumnsInput
    
    def _run(self, url: str, database: str, table: str, cookie: Optional[str] = None) -> str:
        client = get_sqlmap_client()
        
        if not client.is_available():
            return "❌ SQLMap is not installed."
        
        columns = client.enumerate_columns(url=url, database=database, table=table, cookie=cookie)
        
        if columns:
            output = f"📊 Columns in '{database}.{table}' ({len(columns)}):\n"
            for col in columns:
                output += f"  • {col['name']} ({col['type']})\n"
            output += "\n💡 Use sqlmap_dump_table to extract data."
        else:
            output = f"❌ No columns found in table '{table}'."
        
        return output
    
    async def _arun(self, url: str, database: str, table: str, cookie: Optional[str] = None) -> str:
        return self._run(url, database, table, cookie)


class SQLMapDumpTableTool(BaseTool):
    name: str = "sqlmap_dump_table"
    description: str = """Dump data from a database table (limited rows for safety).
    ⚠️ WARNING: Only use on systems you have explicit authorization to test!
    
    This extracts actual data to demonstrate SQL injection severity."""
    args_schema: Type[BaseModel] = SQLMapDumpInput
    
    def _run(self, url: str, database: str, table: str, 
             columns: Optional[List[str]] = None, limit: int = 10,
             cookie: Optional[str] = None) -> str:
        client = get_sqlmap_client()
        
        if not client.is_available():
            return "❌ SQLMap is not installed."
        
        result = client.dump_table(url=url, database=database, table=table,
                                   columns=columns, limit=limit, cookie=cookie)
        
        output = f"""
📤 Data Dump: {database}.{table}
{'='*50}
"""
        if result.get("success"):
            output += result.get("raw_output", "No data captured")[:2000]
        else:
            output += "❌ Dump failed or no data found."
        
        return output
    
    async def _arun(self, url: str, database: str, table: str,
                    columns: Optional[List[str]] = None, limit: int = 10,
                    cookie: Optional[str] = None) -> str:
        return self._run(url, database, table, columns, limit, cookie)


class WAFDetectTool(BaseTool):
    name: str = "detect_waf"
    description: str = """Detect if target has a Web Application Firewall (WAF).
    Use this before scanning to understand what protections are in place."""
    args_schema: Type[BaseModel] = WAFDetectInput
    
    def _run(self, url: str) -> str:
        client = get_sqlmap_client()
        
        if not client.is_available():
            return "❌ SQLMap is not installed."
        
        result = client.detect_waf(url)
        
        if result["waf_detected"]:
            output = f"🛡️ WAF DETECTED!\n"
            if result["waf_name"]:
                output += f"   Type: {result['waf_name']}\n"
            output += "\n⚠️ WAF may block some attack payloads. Consider using evasion techniques."
        else:
            output = "✅ No WAF detected. Target may be more vulnerable to attacks."
        
        return output
    
    async def _arun(self, url: str) -> str:
        return self._run(url)


def get_sqlmap_tools() -> List[BaseTool]:
    """Get all SQLMap tools for the agent"""
    return [
        SQLMapScanTool(),
        SQLMapEnumDatabasesTool(),
        SQLMapEnumTablesTool(),
        SQLMapEnumColumnsTool(),
        SQLMapDumpTableTool(),
        WAFDetectTool(),
    ]
