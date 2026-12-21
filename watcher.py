"""
File Watcher Module for CyberThreatX
Monitors a folder for new EVTX files and processes them automatically.
"""

import os
import sys
import time
import logging
import argparse
from pathlib import Path
from typing import Dict, Any
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import db
import config
from log_ingest import LogIngestor, start_syslog_server
import correlation


# Configure logging
logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL, logging.INFO),
    format=config.LOG_FORMAT,
    datefmt=config.LOG_DATEFMT
)
logger = logging.getLogger(__name__)


class EVTXFileHandler(FileSystemEventHandler):
    """
    Handles file system events for EVTX files.
    """
    
    def __init__(self, db_path: str, rules_folder: str, process_callback):
        """Initializes the EVTX file handler.

        Args:
            db_path: Path to the SQLite database.
            rules_folder: Path to the folder containing Sigma rules.
            process_callback: Function to call when a new file is detected.
        """
        self.db_path = db_path
        self.rules_folder = rules_folder
        self.process_callback = process_callback
        self.processing = set()  # Track files currently being processed
    
    @staticmethod
    def _wait_until_stable(path: str, checks: int = 3, interval: float = 1.0) -> None:
        last = -1
        stable = 0
        for _ in range(60):
            try:
                size = os.path.getsize(path)
            except OSError:
                size = -1
            stable = stable + 1 if size == last and size >= 0 else 0
            if stable >= checks - 1:
                return
            last = size
            time.sleep(interval)

    def on_moved(self, event):
        """Files renamed/moved into the folder are processed like new files."""
        if not event.is_directory:
            class _E:  # minimal shim so on_created can be reused
                is_directory = False
                src_path = event.dest_path
            self.on_created(_E)

    def on_created(self, event):
        """Triggered when a new file or directory is created in the watch path.

        Args:
            event: The watchdog file system event.
        """
        if event.is_directory:
            return
        
        # Check if it's a supported log file
        ext = event.src_path.lower().split('.')[-1]
        if ext not in ['evtx', 'json', 'csv']:
            return
        
        # Normalize path
        src_path = os.path.abspath(event.src_path)
        
        # Avoid processing the same file multiple times
        if src_path in self.processing:
            return
        
        logger.info(f"Detected new EVTX file: {event.src_path}")
        
        # Mark as processing
        self.processing.add(event.src_path)
        
        # Wait until the file size stops changing (large files copy slowly)
        self._wait_until_stable(event.src_path)
        
        # Process the file
        try:
            self.process_callback(event.src_path, self.db_path, self.rules_folder)
        except Exception as e:
            logger.error(f"Error processing {event.src_path}: {str(e)}")
        finally:
            # Remove from processing set
            self.processing.discard(event.src_path)


def process_event_wrapper(event: Dict[str, Any], db_path: str, rules_folder: str):
    """Process a single normalized event."""
    from detect import run_detection_on_event
    try:
        run_detection_on_event(event, db_path, rules_folder)
    except Exception as e:
        logger.error(f"Error processing singleton event: {str(e)}")

def process_file_wrapper(evtx_path: str, db_path: str, rules_folder: str):
    """Wrapper to process any supported log file (EVTX, JSON, CSV).

    Args:
        evtx_path: Path to the file to process.
        db_path: Path to the SQLite database.
        rules_folder: Folder containing Sigma rules.
    """
    logger.info(f"Processing file: {evtx_path}")
    
    try:
        import scanner
        db.init_db(db_path)
        stats = scanner.process_one_file(evtx_path, db_path, rules_folder)
        if stats.get('skipped'):
            logger.info(f"- {os.path.basename(evtx_path)} unchanged since last scan, skipped")
            return

        logger.info(f"✓ Processed {stats['total_events']} events, generated {stats['alerts_generated']} alerts")
        
        # Backfill ATT&CK tactics and correlate related alerts after each file
        if stats['alerts_generated'] > 0:
            scanner.finalize(db_path, rules_folder)
        
    except Exception as e:
        logger.error(f"Error during processing: {str(e)}")
        raise


def _configured_watch_dir(db_path: str, fixed: bool):
    """Folder chosen in the web UI; None when the folder was forced on the command line."""
    if fixed:
        return None
    try:
        return (db.get_setting('watch_dir', '', db_path) or '').strip() or str(config.MONITORED_LOGS_DIR)
    except Exception:
        return None


def start_watcher(watch_dir: str, db_path: str, rules_folder: str, fixed: bool = False):
    """Starts the real-time file system watcher.

    Args:
        watch_dir: The directory to monitor.
        db_path: Path to the database for alert storage.
        rules_folder: Path to the Sigma rules library.
    """
    if not fixed:
        watch_dir = _configured_watch_dir(db_path, False) or watch_dir
    # Create watch directory if it doesn't exist
    Path(watch_dir).mkdir(parents=True, exist_ok=True)
    
    # Initialize database
    logger.info(f"Initializing database: {db_path}")
    db.init_db(db_path)
    
    # Create event handler
    event_handler = EVTXFileHandler(db_path, rules_folder, process_file_wrapper)
    
    # Create observer
    observer = Observer()
    observer.schedule(event_handler, watch_dir, recursive=True)
    
    # Start Syslog server if enabled
    if config.SYSLOG_ENABLED:
        start_syslog_server(config.SYSLOG_HOST, config.SYSLOG_PORT, lambda e: process_event_wrapper(e, db_path, rules_folder))

    logger.info(f"🔍 Starting file watcher...")
    logger.info(f"📁 Watching directory: {os.path.abspath(watch_dir)}")
    logger.info(f"💾 Database: {os.path.abspath(db_path)}")
    if config.SYSLOG_ENABLED:
        logger.info(f"📡 Syslog: Listening on {config.SYSLOG_HOST}:{config.SYSLOG_PORT}")
    logger.info(f"⏸️  Press Ctrl+C to stop")
    logger.info("=" * 80)
    
    # Start observer
    observer.start()
    
    current = os.path.abspath(watch_dir)
    try:
        while True:
            time.sleep(2)
            # Folder can be changed from the web UI (Settings > General): follow it live.
            wanted = _configured_watch_dir(db_path, fixed)
            if wanted and os.path.abspath(wanted) != current:
                try:
                    Path(wanted).mkdir(parents=True, exist_ok=True)
                    observer.unschedule_all()
                    observer.schedule(event_handler, wanted, recursive=True)
                    current = os.path.abspath(wanted)
                    logger.info(f"📁 Now watching: {current}")
                except Exception as e:
                    logger.error(f"Cannot switch watch folder to {wanted}: {e}")
                    current = os.path.abspath(wanted)
    except KeyboardInterrupt:
        logger.info("\n🛑 Stopping file watcher...")
        observer.stop()
    
    observer.join()
    logger.info("✓ File watcher stopped")


def main():
    """
    Main entry point for the watcher.
    """
    parser = argparse.ArgumentParser(
        description="CyberThreatX - Real-time EVTX File Watcher",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python watcher.py
  python watcher.py --watch-dir /path/to/logs --db custom.db
  
The watcher will monitor the specified directory for new .evtx files
and automatically process them using the CyberThreatX detection engine.
        """
    )
    
    parser.add_argument(
        '--watch-dir',
        type=str,
        default=None,
        help='Directory to watch (default: the folder set in the web UI, else monitored_logs)'
    )
    
    parser.add_argument(
        '--db',
        type=str,
        default=config.DB_PATH,
        help=f'Path to SQLite database (default: {config.DB_PATH})'
    )
    
    parser.add_argument(
        '--rules-folder',
        type=str,
        default='sigma_rules',
        help='Folder containing Sigma rules (default: sigma_rules)'
    )
    
    args = parser.parse_args()
    
    # Start watcher with rules-folder support
    # We need to update start_watcher as well to pass rules-folder
    start_watcher(args.watch_dir or str(config.MONITORED_LOGS_DIR), args.db, args.rules_folder, fixed=bool(args.watch_dir))


if __name__ == "__main__":
    main()
