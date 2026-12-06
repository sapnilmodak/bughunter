"""
Logger - Structured logging

Provides structured logging with multiple log levels, file/console output,
and automatic log rotation. Uses structlog in production for JSON logging.
"""

import logging
import sys
import os
from typing import Optional
from pathlib import Path
from logging.handlers import RotatingFileHandler

# Try to import structlog, fallback to standard logging
try:
    import structlog
    STRUCTLOG_AVAILABLE = True
except ImportError:
    STRUCTLOG_AVAILABLE = False


class Logger:
    """
    Structured logger for SIORF.
    
    Provides multiple log levels, file and console output,
    and automatic log rotation. Uses structlog in production.
    """
    
    _loggers: dict = {}
    _default_level = logging.INFO
    _structlog_configured = False
    
    @classmethod
    def _configure_structlog(cls):
        """Configure structlog for structured logging."""
        if not STRUCTLOG_AVAILABLE or cls._structlog_configured:
            return
        
        is_production = os.getenv("ENVIRONMENT", "development") == "production"
        
        if is_production:
            # JSON format for production
            structlog.configure(
                processors=[
                    structlog.stdlib.filter_by_level,
                    structlog.stdlib.add_logger_name,
                    structlog.stdlib.add_log_level,
                    structlog.stdlib.PositionalArgumentsFormatter(),
                    structlog.processors.TimeStamper(fmt="iso"),
                    structlog.processors.StackInfoRenderer(),
                    structlog.processors.format_exc_info,
                    structlog.processors.UnicodeDecoder(),
                    structlog.processors.JSONRenderer()
                ],
                context_class=dict,
                logger_factory=structlog.stdlib.LoggerFactory(),
                wrapper_class=structlog.stdlib.BoundLogger,
                cache_logger_on_first_use=True,
            )
        else:
            # Human-readable format for development
            structlog.configure(
                processors=[
                    structlog.stdlib.filter_by_level,
                    structlog.stdlib.add_logger_name,
                    structlog.stdlib.add_log_level,
                    structlog.stdlib.PositionalArgumentsFormatter(),
                    structlog.processors.TimeStamper(fmt="iso"),
                    structlog.processors.StackInfoRenderer(),
                    structlog.processors.format_exc_info,
                    structlog.processors.UnicodeDecoder(),
                    structlog.dev.ConsoleRenderer()
                ],
                context_class=dict,
                logger_factory=structlog.stdlib.LoggerFactory(),
                wrapper_class=structlog.stdlib.BoundLogger,
                cache_logger_on_first_use=True,
            )
        
        cls._structlog_configured = True
    
    @classmethod
    def get_logger(
        cls,
        name: str,
        level: Optional[int] = None,
        log_file: Optional[str] = None
    ):
        """
        Get or create a logger instance.
        
        Args:
            name: Logger name (typically __name__)
            level: Log level (default: from LOG_LEVEL env or INFO)
            log_file: Optional log file path
            
        Returns:
            Logger instance (structlog if available, else standard logging)
        """
        # Get log level from environment
        log_level_str = os.getenv("LOG_LEVEL", "INFO").upper()
        log_level_map = {
            "DEBUG": logging.DEBUG,
            "INFO": logging.INFO,
            "WARNING": logging.WARNING,
            "ERROR": logging.ERROR,
            "CRITICAL": logging.CRITICAL
        }
        default_level = log_level_map.get(log_level_str, logging.INFO)
        
        if STRUCTLOG_AVAILABLE:
            cls._configure_structlog()
            logger = structlog.get_logger(name)
            # Set level on underlying stdlib logger
            stdlib_logger = logging.getLogger(name)
            stdlib_logger.setLevel(level or default_level)
            return logger
        else:
            # Fallback to standard logging
            if name in cls._loggers:
                return cls._loggers[name]
            
            logger = logging.getLogger(name)
            logger.setLevel(level or default_level)
            
            # Console handler
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setLevel(level or default_level)
            console_format = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            console_handler.setFormatter(console_format)
            logger.addHandler(console_handler)
            
            # File handler (if specified)
            if log_file:
                file_handler = RotatingFileHandler(
                    log_file,
                    maxBytes=10 * 1024 * 1024,  # 10MB
                    backupCount=5
                )
                file_handler.setLevel(level or default_level)
                file_format = logging.Formatter(
                    '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'
                )
                file_handler.setFormatter(file_format)
                logger.addHandler(file_handler)
            
            cls._loggers[name] = logger
            return logger
    
    @classmethod
    def set_default_level(cls, level: int) -> None:
        """
        Set default log level.
        
        Args:
            level: Log level (logging.DEBUG, INFO, WARNING, ERROR, CRITICAL)
        """
        cls._default_level = level
        for logger in cls._loggers.values():
            logger.setLevel(level)

