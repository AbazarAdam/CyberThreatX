"""
Threat Intelligence Enrichment Module for CyberThreatX
Extracts IOCs from alerts and queries reputation feeds (OTX, VirusTotal).
"""

import re
import requests
import json
import logging
import threading
from datetime import datetime
from typing import Dict, List, Any, Optional
import db
import config

logger = logging.getLogger(__name__)


def get_otx_key(db_path: str = config.DB_PATH) -> str:
    """OTX API key from the Settings page (database) with the config/env value as fallback."""
    return (db.get_setting('otx_api_key', '', db_path) or config.OTX_API_KEY or '').strip()

class ThreatIntelEngine:
    """Handles IOC extraction and enrichment."""
    
    # Simple regex for IOC extraction
    IP_REGEX = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    DOMAIN_REGEX = r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\b'
    HASH_REGEX = r'\b[a-fA-F0-9]{32,64}\b' # MD5, SHA1, SHA256

    FILE_EXTENSIONS = {
        'exe', 'dll', 'sys', 'bat', 'cmd', 'ps1', 'psm1', 'vbs', 'js', 'jse', 'wsf', 'msi', 'lnk', 'tmp',
        'log', 'txt', 'dat', 'ini', 'cfg', 'xml', 'json', 'evtx', 'etl', 'db', 'pf', 'cpl', 'scr', 'com',
        'cab', 'zip', 'rar', '7z', 'gz', 'tar', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'htm',
        'html', 'hta', 'png', 'jpg', 'gif', 'ico', 'manifest', 'mui', 'nls', 'mof', 'reg', 'inf', 'cat',
        'dmp', 'bin', 'py', 'sct', 'wsc', 'xsl', 'chm', 'ocx', 'drv', 'efi',
    }

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """True for loopback, link-local, unspecified and RFC1918 addresses (never worth querying)."""
        import ipaddress
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast

    def __init__(self, db_path: str = config.DB_PATH):
        """Initializes the Threat Intel engine.

        Args:
            db_path: Path to the SQLite database.
        """
        self.db_path = db_path

    def extract_iocs(self, data: Dict[str, Any]) -> Dict[str, List[str]]:
        """Recursively search for IOCs in a dictionary."""
        iocs = {'ip': set(), 'domain': set(), 'hash': set()}
        
        data_str = json.dumps(data)
        
        # Find IPs
        ips = re.findall(self.IP_REGEX, data_str)
        for ip in ips:
            parts = ip.split('.')
            if not all(p.isdigit() and int(p) <= 255 for p in parts):
                continue
            if not self._is_private_ip(ip):
                iocs['ip'].add(ip)
                
        # Find Domains
        domains = re.findall(self.DOMAIN_REGEX, data_str)
        for domain in domains:
            tld = domain.rsplit('.', 1)[-1].lower()
            if tld in self.FILE_EXTENSIONS or not tld.isalpha() or len(tld) < 2:
                continue  # file names like powershell.exe are not domains
            if not domain.endswith(('.local', '.lan', '.internal', '.localdomain')):
                iocs['domain'].add(domain)
                
        # Find Hashes
        hashes = re.findall(self.HASH_REGEX, data_str)
        for h in hashes:
            iocs['hash'].add(h)
            
        return {k: list(v) for k, v in iocs.items()}

    def query_otx(self, ioc_type: str, ioc_value: str) -> Optional[Dict[str, Any]]:
        """Queries AlienVault OTX for an IOC.

        Args:
            ioc_type: Type of IOC ('ip', 'domain', 'hash').
            ioc_value: The IOC value to query.

        Returns:
            The OTX response dictionary or None.
        """
        api_key = get_otx_key(self.db_path)
        if not api_key:
            return None
            
        # OTX Type mapping
        otx_types = {'ip': 'IPv4', 'domain': 'domain', 'hash': 'file'}
        otx_type = otx_types.get(ioc_type)
        
        url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{ioc_value}/general"
        headers = {'X-OTX-API-KEY': api_key}
        
        try:
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                return response.json()
        except Exception as e:
            logger.error(f"OTX query error for {ioc_value}: {e}")
        return None

    def _cached_otx(self, ioc_type: str, value: str) -> Optional[Dict[str, Any]]:
        """Looks an IOC up in the local cache before calling OTX, storing fresh answers."""
        expiry_days = getattr(config, 'INTEL_CACHE_EXPIRY_DAYS', 7)
        try:
            with db.get_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT result FROM threat_intel_cache WHERE ioc_type = ? AND ioc_value = ? AND source = 'OTX' "
                    "AND last_queried >= datetime('now', ?)",
                    (ioc_type, value, f'-{int(expiry_days)} days')
                ).fetchone()
                if row and row['result']:
                    return json.loads(row['result'])
        except Exception as e:
            logger.debug(f"Intel cache read failed: {e}")

        result = self.query_otx(ioc_type, value)
        if result is not None:
            try:
                with db.get_connection(self.db_path) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO threat_intel_cache (ioc_type, ioc_value, source, result, last_queried) "
                        "VALUES (?, ?, 'OTX', ?, CURRENT_TIMESTAMP)",
                        (ioc_type, value, json.dumps(result)[:200000])
                    )
            except Exception as e:
                logger.debug(f"Intel cache write failed: {e}")
        return result

    def enrich_alert(self, alert_id: int):
        """Performs background enrichment for a specific alert.

        Args:
            alert_id: The ID of the alert to enrich.
        """
        alert = db.get_alert_by_id(alert_id, self.db_path)
        if not alert:
            return

        iocs = self.extract_iocs(alert['raw_event'])
        enrichment_results = []
        
        for ioc_type, values in iocs.items():
            for val in values:
                result = self._cached_otx(ioc_type, val)
                if result and result.get('pulse_info', {}).get('count', 0) > 0:
                    enrichment_results.append({
                        'type': ioc_type,
                        'value': val,
                        'source': 'OTX',
                        'pulses': result['pulse_info']['count']
                    })
                    
        if enrichment_results:
            # Update alert with summary
            with db.get_connection(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "UPDATE alerts SET threat_intel = ? WHERE id = ?",
                    (json.dumps(enrichment_results), alert_id)
                )

def enrich_alert_background(alert_id: int, db_path: str = config.DB_PATH):
    """Entry point for background enrichment thread.

    Args:
        alert_id: The ID of the alert to enrich.
        db_path: Path to the SQLite database.
    """
    if not get_otx_key(db_path):
        return  # nothing to query without an API key; avoids a thread per alert
    engine = ThreatIntelEngine(db_path)
    thread = threading.Thread(target=engine.enrich_alert, args=(alert_id,), daemon=True)
    thread.start()
    logger.info(f"[*] Started background enrichment for alert {alert_id}")
