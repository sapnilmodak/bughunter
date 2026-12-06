"""
SIORF Main Entry Point

Command-line interface for SIORF vulnerability scanner.
"""

import asyncio
import sys
import os
import argparse
from pathlib import Path

from .config import get_config
from .controller import Orchestrator
from .utils.logger import Logger


def create_parser() -> argparse.ArgumentParser:
    """
    Create command-line argument parser.
    
    Returns:
        ArgumentParser instance
    """
    parser = argparse.ArgumentParser(
        description="SIORF - Self-Intelligent Offensive Reconnaissance Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Run vulnerability scan")
    scan_parser.add_argument("target", help="Target URL or domain")
    scan_parser.add_argument("--config", help="Configuration file path")
    scan_parser.add_argument("--output", help="Output directory for reports")
    scan_parser.add_argument("--depth", help="Crawl depth (default: unlimited)")
    scan_parser.add_argument("--scope", help="Scope file (domain allowlist)")
    
    # Test command
    test_parser = subparsers.add_parser("test", help="Run single YAML test")
    test_parser.add_argument("yaml_file", help="Path to YAML test file")
    test_parser.add_argument("--target", required=True, help="Target URL")
    test_parser.add_argument("--output", help="Output directory")
    
    # Report command
    report_parser = subparsers.add_parser("report", help="Generate report")
    report_parser.add_argument("scan_id", help="Scan job ID")
    report_parser.add_argument("--format", choices=["html", "json", "markdown"], default="html")
    report_parser.add_argument("--output", help="Output file path")
    
    # Resume command
    resume_parser = subparsers.add_parser("resume", help="Resume paused scan")
    resume_parser.add_argument("scan_id", help="Scan job ID")
    
    # Status command
    status_parser = subparsers.add_parser("status", help="Check scan status")
    status_parser.add_argument("scan_id", help="Scan job ID")
    
    # Serve command (web server)
    serve_parser = subparsers.add_parser("serve", help="Start web server")
    serve_parser.add_argument("--host", default=os.getenv("SIORF_HOST", "0.0.0.0"), help="Host to bind to")
    serve_parser.add_argument("--port", type=int, default=8000, help="Port to bind to")
    serve_parser.add_argument("--reload", action="store_true", help="Enable auto-reload")
    
    return parser


async def cmd_scan(args) -> int:
    """
    Execute scan command.
    
    Args:
        args: Parsed arguments
        
    Returns:
        Exit code
    """
    logger = Logger.get_logger(__name__)
    logger.info(f"Starting scan for target: {args.target}")
    
    # Load configuration
    config = get_config()
    if args.config:
        config = get_config()  # Load from file
    
    # Load scope file if provided
    scope_config = {}
    if args.scope:
        from .utils.scope_validator import ScopeValidator
        scope_validator = ScopeValidator()
        try:
            scope_validator.load_scope_file(args.scope)
            scope_config = scope_validator.get_rules()
        except Exception as e:
            logger.error(f"Failed to load scope file: {e}")
            return 1
    
    # Create orchestrator
    orchestrator = Orchestrator(config=config.config)
    
    # Use scan manager for multi-target support
    if hasattr(orchestrator, 'target_handler'):
        # Load targets (support single URL or file)
        targets = orchestrator.target_handler.load_targets(args.target)
        logger.info(f"Loaded {len(targets)} targets")
    else:
        targets = [{"url": args.target}]
    
    # Start worker pool
    await orchestrator.worker_pool.start()
    
    try:
        # Create scan jobs for all targets
        jobs = []
        for target in targets:
            # Handle both Target objects and dicts
            if hasattr(target, 'url'):
                target_url = target.url
            elif isinstance(target, dict):
                target_url = target.get("url", args.target)
            else:
                target_url = str(target) if target else args.target
            
            job = await orchestrator.create_scan_job(
                target=target_url,
                config={
                    "output": args.output,
                    "depth": args.depth or "unlimited",
                    "scope": scope_config
                }
            )
            jobs.append(job)
        
        # Start all scans
        for job in jobs:
            await orchestrator.start_scan(job.job_id)
            logger.info(f"Scan job {job.job_id} started for {job.target}")
        
        logger.info(f"Use 'siorf status <job_id>' to check status")
        logger.info(f"Use 'siorf resume <job_id>' to resume if paused")
        
        # Wait for all scans to complete (or run in background)
        # For now, wait for completion
        for job in jobs:
            while job.state.value not in ["completed", "failed", "cancelled"]:
                await asyncio.sleep(1)
                job = await orchestrator.get_job_status(job.job_id)
                if not job:
                    break
        
        # Aggregate results if scan manager available
        if hasattr(orchestrator, 'result_aggregator') and jobs:
            results = []
            for job in jobs:
                if job.state.value == "completed":
                    # Get findings from job (would need to be stored)
                    results.append({"success": True, "findings": []})
            if results:
                aggregated = orchestrator.result_aggregator.aggregate_results(results)
                logger.info(orchestrator.result_aggregator.generate_summary(aggregated))
        
        # Shutdown worker pool
        await orchestrator.worker_pool.shutdown()
        
        return 0
        
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        return 1
    finally:
        await orchestrator.shutdown()


async def cmd_test(args) -> int:
    """
    Execute test command.
    
    Args:
        args: Parsed arguments
        
    Returns:
        Exit code
    """
    logger = Logger.get_logger(__name__)
    logger.info(f"Running test: {args.yaml_file} on {args.target}")
    
    from .yaml_interpreter.test_runner import TestRunner
    from .exploitation.poc_builder import PoCBuilder
    
    try:
        # Initialize test runner
        test_runner = TestRunner()
        
        # Parse target endpoint and parameter
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(args.target)
        params = parse_qs(parsed.query) if parsed.query else {}
        target_param = list(params.keys())[0] if params else "q"
        
        # Run test
        result = await test_runner.run_test(
            yaml_file=args.yaml_file,
            target_endpoint=args.target,
            target_param=target_param
        )
        
        # Print results
        logger.info(f"Test completed: {result['vulnerabilities_found']} vulnerabilities found")
        
        # Generate PoCs if findings exist
        if result['findings']:
            poc_builder = PoCBuilder()
            for finding in result['findings']:
                poc = poc_builder.build(
                    finding={
                        "vulnerability": finding.vulnerability,
                        "endpoint": finding.endpoint,
                        "parameter": finding.parameter,
                        "payload": finding.payload,
                        "method": finding.method
                    }
                )
                logger.info(f"\nPoC for {finding.vulnerability.upper()}:")
                logger.info(f"cURL: {poc.formats.get('curl', '')}")
                logger.info(f"Python: {poc.formats.get('python', '')}")
        
        return 0
        
    except Exception as e:
        logger.error(f"Test execution failed: {e}")
        import traceback
        traceback.print_exc()
        return 1


async def cmd_report(args) -> int:
    """
    Execute report command.
    
    Args:
        args: Parsed arguments
        
    Returns:
        Exit code
    """
    logger = Logger.get_logger(__name__)
    logger.info(f"Generating report for scan: {args.scan_id}")
    
    # Report generation will be implemented with reporting module
    logger.warning("Report generation not yet implemented")
    
    return 0


async def cmd_resume(args) -> int:
    """
    Execute resume command.
    
    Args:
        args: Parsed arguments
        
    Returns:
        Exit code
    """
    logger = Logger.get_logger(__name__)
    
    config = get_config()
    orchestrator = Orchestrator(config=config.config)
    
    try:
        await orchestrator.resume_scan(args.scan_id)
        logger.info(f"Resumed scan job {args.scan_id}")
        return 0
    except Exception as e:
        logger.error(f"Resume failed: {e}")
        return 1
    finally:
        await orchestrator.shutdown()


async def cmd_status(args) -> int:
    """
    Execute status command.
    
    Args:
        args: Parsed arguments
        
    Returns:
        Exit code
    """
    logger = Logger.get_logger(__name__)
    
    config = get_config()
    orchestrator = Orchestrator(config=config.config)
    
    try:
        job = await orchestrator.get_job_status(args.scan_id)
        if job:
            logger.info(f"Scan job {args.scan_id}: {job.state.value}")
            return 0
        else:
            logger.error(f"Scan job {args.scan_id} not found")
            return 1
    finally:
        await orchestrator.shutdown()


def cmd_serve(args) -> int:
    """
    Execute serve command - start web server.
    
    Args:
        args: Parsed arguments
        
    Returns:
        Exit code
    """
    import uvicorn
    from .api.server import create_app
    
    logger = Logger.get_logger(__name__)
    logger.info(f"Starting web server on {args.host}:{args.port}")
    
    app = create_app()
    
    try:
        # uvicorn.run() creates its own event loop, so this must be non-async
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            reload=args.reload,
            log_level="info"
        )
        return 0
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
        return 0
    except Exception as e:
        logger.error(f"Server error: {e}")
        return 1


async def main_async() -> int:
    """Main async entry point."""
    parser = create_parser()
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    commands = {
        "scan": cmd_scan,
        "test": cmd_test,
        "report": cmd_report,
        "resume": cmd_resume,
        "status": cmd_status,
    }
    
    handler = commands.get(args.command)
    if not handler:
        parser.print_help()
        return 1
    
    return await handler(args)


def main() -> int:
    """
    Main entry point.
    
    Returns:
        Exit code
    """
    parser = create_parser()
    args = parser.parse_args()
    
    # Handle serve command specially - it uses uvicorn.run() which creates its own event loop
    # So we must not run it inside asyncio.run()
    if args.command == "serve":
        return cmd_serve(args)
    
    try:
        return asyncio.run(main_async())
    except KeyboardInterrupt:
        print("\nInterrupted by user")
        return 130
    except Exception as e:
        print(f"Fatal error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

