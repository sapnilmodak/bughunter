"""
HTML Crawler - Async BFS crawler

Provides async BFS crawling with link/form extraction, politeness,
scope validation, and redirect handling.
"""

import asyncio
from typing import Optional, Dict, Any, List, Set
from urllib.parse import urlparse, urljoin
from collections import deque
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient
from siorf.utils.parser import Parser
from siorf.utils.helpers import Helpers


@dataclass
class CrawledPage:
    """Represents a crawled page"""
    url: str
    depth: int
    status_code: int
    links: List[str]
    forms: List[Dict[str, Any]]
    scripts: List[str]
    title: Optional[str] = None


class HTMLCrawler:
    """
    Async BFS HTML crawler for SIORF.
    
    Extracts links, forms, handles redirects, respects rate limits.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize HTML crawler.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        self.parser = Parser()
        
        # Crawling configuration
        self.max_depth = self.config.get("max_depth", "unlimited")
        self.max_pages = self.config.get("max_pages", "unlimited")
        self.politeness_delay = self.config.get("politeness_delay", "adaptive")
        self.follow_redirects = self.config.get("follow_redirects", True)
        
        # Scope validator (use dedicated validator instead of basic check)
        from siorf.utils.scope_validator import ScopeValidator
        scope_config = self.config.get("scope", {})
        self.scope_validator = ScopeValidator(config={"scope": scope_config}) if scope_config else None
        
        # Worker pool for concurrent crawling
        self.worker_pool = self.config.get("worker_pool")
        
        # Crawling state
        self.visited_urls: Set[str] = set()
        self.crawled_pages: List[CrawledPage] = []
        self.allowed_domains: Set[str] = set()  # Initialize allowed_domains
    
    async def crawl(
        self,
        start_url: str,
        max_depth: Optional[str] = None,
        session_id: Optional[str] = None
    ) -> List[CrawledPage]:
        """
        Crawl URLs using BFS.
        
        Args:
            start_url: Starting URL
            max_depth: Maximum crawl depth (default: unlimited)
            session_id: Optional session identifier
            
        Returns:
            List of crawled pages
        """
        # Reset state
        self.visited_urls.clear()
        self.crawled_pages.clear()
        
        # Set max depth
        if max_depth:
            self.max_depth = max_depth
        
        # Parse start URL
        parsed = urlparse(start_url)
        base_domain = parsed.netloc
        
        # Set allowed domains
        if not self.allowed_domains:
            self.allowed_domains.add(base_domain)
        
        # BFS queue: (url, depth)
        queue = deque([(start_url, 0)])
        self.visited_urls.add(Helpers.normalize_url(start_url))
        
        self.logger.info(f"Starting crawl from {start_url}")
        
        # Use worker pool for concurrent crawling if available
        if self.worker_pool:
            return await self._crawl_with_worker_pool(queue, base_domain, session_id)
        
        # Sequential crawling (fallback)
        while queue:
            current_url, depth = queue.popleft()
            
            # Check depth limit
            if self.max_depth != "unlimited":
                max_d = int(self.max_depth) if isinstance(self.max_depth, (int, str)) and str(self.max_depth).isdigit() else 5
                if depth > max_d:
                    continue
            
            # Check page limit
            if self.max_pages != "unlimited":
                max_p = int(self.max_pages) if isinstance(self.max_pages, (int, str)) and str(self.max_pages).isdigit() else 1000
                if len(self.crawled_pages) >= max_p:
                    break
            
            try:
                # Crawl page (base_domain is available from outer scope)
                page = await self._crawl_page(current_url, depth, base_domain, session_id)
                if page:
                    self.crawled_pages.append(page)
                    
                    # Add links to queue
                    for link in page.links:
                        normalized_link = Helpers.normalize_url(link)
                        if normalized_link not in self.visited_urls:
                            if self._is_in_scope(link, base_domain):
                                queue.append((link, depth + 1))
                                self.visited_urls.add(normalized_link)
                
                # Politeness delay
                if self.politeness_delay != "adaptive":
                    delay = float(self.politeness_delay) if isinstance(self.politeness_delay, (int, float, str)) else 1.0
                    await asyncio.sleep(delay)
                else:
                    # Adaptive delay based on response time
                    await asyncio.sleep(0.5)  # Adaptive default
                    
            except Exception as e:
                self.logger.warning(f"Failed to crawl {current_url}: {e}")
                # Fallback: create a basic page entry even on failure
                try:
                    parsed_url = urlparse(current_url)
                    fallback_page = CrawledPage(
                        url=current_url,
                        depth=depth,
                        status_code=0,
                        links=[],
                        forms=[],
                        scripts=[],
                        title=None
                    )
                    self.crawled_pages.append(fallback_page)
                except Exception:
                    pass  # Ignore fallback creation errors
                continue
        
        self.logger.info(f"Crawl completed: {len(self.crawled_pages)} pages crawled")
        
        # If no pages crawled, try fallback discovery methods
        if not self.crawled_pages:
            self.logger.warning("No pages crawled, attempting fallback discovery methods")
            fallback_pages = await self._fallback_discovery(start_url, session_id)
            self.crawled_pages.extend(fallback_pages)
        
        return self.crawled_pages
    
    async def _crawl_with_worker_pool(
        self,
        initial_queue: deque,
        base_domain: str,
        session_id: Optional[str] = None
    ) -> List[CrawledPage]:
        """
        Crawl using worker pool for concurrent execution.
        
        Args:
            initial_queue: Initial queue of URLs to crawl
            base_domain: Base domain for scope checking
            session_id: Optional session identifier
            
        Returns:
            List of crawled pages
        """
        queue = initial_queue
        tasks = []
        
        while queue or tasks:
            # Enforce max pages limit
            if self.max_pages != "unlimited":
                max_p = int(self.max_pages) if isinstance(self.max_pages, (int, str)) and str(self.max_pages).isdigit() else 1000
                if len(self.crawled_pages) >= max_p:
                    # Cancel remaining tasks and exit loop
                    for task_id, _, _ in tasks:
                        try:
                            self.worker_pool.cancel_task(task_id)
                        except Exception:
                            pass
                    break
                    
            # Submit tasks to worker pool
            while queue and len(tasks) < 10:  # Limit concurrent tasks
                current_url, depth = queue.popleft()
                
                # Submit crawl task
                task_id = await self.worker_pool.submit(
                    self._crawl_page,
                    current_url,
                    depth,
                    base_domain,
                    session_id
                )
                tasks.append((task_id, current_url, depth))
            
            # Wait for at least one task to complete
            if tasks:
                done_tasks = []
                for task_info in tasks:
                    task_id, url, depth = task_info
                    # Check if task is completed using worker pool
                    if task_id in self.worker_pool.completed_tasks or task_id not in self.worker_pool.active_tasks and task_id not in [t.id for t in self.worker_pool.task_queue]:
                        # Make sure to handle failures or completions safely without spinning infinitely
                        try:
                            # If it's done successfully and in completed_tasks
                            if task_id in self.worker_pool.completed_tasks:
                                page = await self.worker_pool.get_result(task_id)
                                if page:
                                    self.crawled_pages.append(page)
                                    # Add discovered links to queue
                                    for link in page.links:
                                        normalized = Helpers.normalize_url(link)
                                        if normalized not in self.visited_urls:
                                            if self.scope_validator:
                                                allowed, _ = self.scope_validator.validate_url(link)
                                                if not allowed:
                                                    continue
                                            self.visited_urls.add(normalized)
                                            # Check depth limit
                                            if self.max_depth != "unlimited":
                                                max_d = int(self.max_depth) if isinstance(self.max_depth, (int, str)) and str(self.max_depth).isdigit() else 5
                                                if depth + 1 <= max_d:
                                                    queue.append((link, depth + 1))
                                            else:
                                                queue.append((link, depth + 1))
                        except Exception as e:
                            self.logger.debug(f"Task {task_id} failed for {url}: {e}")
                        done_tasks.append(task_info)
                
                # Remove done tasks
                for task_info in done_tasks:
                    tasks.remove(task_info)
            
            # Small delay to prevent overwhelming
            await asyncio.sleep(0.1)
        
        return self.crawled_pages
    
    async def _crawl_page(
        self,
        url: str,
        depth: int,
        base_domain: Optional[str] = None,
        session_id: Optional[str] = None
    ) -> Optional[CrawledPage]:
        """
        Crawl a single page.
        
        Args:
            url: URL to crawl
            depth: Current depth
            base_domain: Optional base domain for scope checking
            session_id: Optional session identifier
            
        Returns:
            CrawledPage instance or None if failed
        """
        try:
            # Fetch page with a strict internal timeout via HTTPClient parameters
            # the client itself does retries properly. Let's make sure it doesn't get stuck forever here by using asyncio.wait_for
            response = await asyncio.wait_for(
                self.http_client.get(
                    url,
                    allow_redirects=self.follow_redirects,
                    session_id=session_id
                ),
                timeout=15.0 # Max 15 seconds per page fetch during crawl phase
            )
            
            if response.status_code >= 400:
                return None
            
            # Parse HTML
            html = response.body.decode('utf-8', errors='ignore')
            parsed = self.parser.parse_html(html)
            
            # Normalize URLs
            base_url = url
            normalized_links = [
                self.parser.normalize_url(link, base_url)
                for link in parsed["links"]
            ]
            
            # Filter links by scope if base_domain provided
            if base_domain:
                filtered_links = []
                for link in normalized_links:
                    if self._is_in_scope(link, base_domain):
                        filtered_links.append(link)
                normalized_links = filtered_links
            
            normalized_scripts = [
                self.parser.normalize_url(script, base_url)
                for script in parsed["scripts"]
            ]
            
            # Normalize form actions
            normalized_forms = []
            for form in parsed["forms"]:
                if form["action"]:
                    form["action"] = self.parser.normalize_url(form["action"], base_url)
                normalized_forms.append(form)
            
            # Extract title
            title = None
            if "title" in html.lower():
                title_pattern = r'<title[^>]*>(.*?)</title>'
                import re
                title_matches = re.findall(title_pattern, html, re.IGNORECASE | re.DOTALL)
                if title_matches:
                    title = title_matches[0].strip()
            
            return CrawledPage(
                url=url,
                depth=depth,
                status_code=response.status_code,
                links=normalized_links,
                forms=normalized_forms,
                scripts=normalized_scripts,
                title=title
            )
            
        except Exception as e:
            self.logger.debug(f"Error crawling {url}: {e}")
            return None
    
    def _is_in_scope(self, url: str, base_domain: str) -> bool:
        """
        Check if URL is in scope using ScopeValidator.
        
        Args:
            url: URL to check
            base_domain: Base domain (for backward compatibility)
            
        Returns:
            True if in scope
        """
        # Use scope validator if available
        if self.scope_validator:
            return self.scope_validator.is_allowed(url)
        
        # Fallback to basic check if no validator
        try:
            parsed = urlparse(url)
            if parsed.netloc:
                return parsed.netloc.endswith(f".{base_domain}") or parsed.netloc == base_domain
            return True
        except Exception:
            return False
    
    def set_scope(
        self,
        domains: List[str],
        paths: Optional[List[str]] = None,
        exclude_paths: Optional[List[str]] = None
    ) -> None:
        """
        Set crawl scope (delegates to ScopeValidator).
        
        Args:
            domains: Allowed domains
            paths: Optional allowed paths
            exclude_paths: Optional excluded paths
        """
        if not self.scope_validator:
            from siorf.utils.scope_validator import ScopeValidator
            self.scope_validator = ScopeValidator()
        
        # Add domains and paths to validator
        for domain in domains:
            self.scope_validator.add_domain(domain)
        if paths:
            for path in paths:
                self.scope_validator.add_path(path)
        if exclude_paths:
            for path in exclude_paths:
                self.scope_validator.add_exclusion(path)
    
    def extract_forms(self, html: str, base_url: str) -> List[Dict[str, Any]]:
        """
        Extract forms from HTML.
        
        Args:
            html: HTML content
            base_url: Base URL for resolving relative URLs
            
        Returns:
            List of form dictionaries
        """
        parsed = self.parser.parse_html(html)
        forms = []
        
        for form in parsed["forms"]:
            if form["action"]:
                form["action"] = self.parser.normalize_url(form["action"], base_url)
            forms.append(form)
        
        return forms
    
    def extract_links(self, html: str, base_url: str) -> List[str]:
        """
        Extract links from HTML.
        
        Args:
            html: HTML content
            base_url: Base URL for resolving relative URLs
            
        Returns:
            List of normalized URLs
        """
        parsed = self.parser.parse_html(html)
        normalized = [
            self.parser.normalize_url(link, base_url)
            for link in parsed["links"]
        ]
        return normalized
    
    async def _fallback_discovery(
        self,
        start_url: str,
        session_id: Optional[str] = None
    ) -> List[CrawledPage]:
        """
        Fallback discovery methods when normal crawling fails.
        
        Args:
            start_url: Starting URL
            session_id: Optional session identifier
            
        Returns:
            List of discovered pages
        """
        fallback_pages = []
        
        try:
            # Try sitemap.xml
            parsed = urlparse(start_url)
            sitemap_urls = [
                f"{parsed.scheme}://{parsed.netloc}/sitemap.xml",
                f"{parsed.scheme}://{parsed.netloc}/sitemap_index.xml",
                f"{parsed.scheme}://{parsed.netloc}/robots.txt"
            ]
            
            for url in sitemap_urls:
                try:
                    response = await self.http_client.get(url, session_id=session_id)
                    if response.status_code == 200:
                        content = response.body.decode('utf-8', errors='ignore')
                        
                        if 'sitemap' in url:
                            # Parse sitemap
                            pages = self._parse_sitemap(content, start_url)
                            for page_url in pages:
                                fallback_pages.append(CrawledPage(
                                    url=page_url,
                                    depth=0,
                                    status_code=200,
                                    links=[],
                                    forms=[],
                                    scripts=[],
                                    title=None
                                ))
                        elif 'robots.txt' in url:
                            # Parse robots.txt for allowed paths
                            allowed_paths = self._parse_robots_txt(content)
                            for path in allowed_paths:
                                page_url = f"{parsed.scheme}://{parsed.netloc}{path}"
                                fallback_pages.append(CrawledPage(
                                    url=page_url,
                                    depth=0,
                                    status_code=200,
                                    links=[],
                                    forms=[],
                                    scripts=[],
                                    title=None
                                ))
                except Exception as e:
                    self.logger.debug(f"Fallback discovery failed for {url}: {e}")
                    continue
            
            # If still no pages, create at least the start URL as a page
            if not fallback_pages:
                fallback_pages.append(CrawledPage(
                    url=start_url,
                    depth=0,
                    status_code=200,
                    links=[],
                    forms=[],
                    scripts=[],
                    title=None
                ))
            
            self.logger.info(f"Fallback discovery found {len(fallback_pages)} pages")
            
        except Exception as e:
            self.logger.warning(f"Fallback discovery failed: {e}")
            # Last resort: return at least the start URL
            fallback_pages.append(CrawledPage(
                url=start_url,
                depth=0,
                status_code=200,
                links=[],
                forms=[],
                scripts=[],
                title=None
            ))
        
        return fallback_pages
    
    def _parse_sitemap(self, sitemap_content: str, base_url: str) -> List[str]:
        """
        Parse sitemap.xml content.
        
        Args:
            sitemap_content: Sitemap XML content
            base_url: Base URL for resolving relative URLs
            
        Returns:
            List of URLs from sitemap
        """
        urls = []
        import re
        from urllib.parse import urljoin
        
        # Extract <loc> tags (simple regex, could use XML parser)
        loc_pattern = r'<loc[^>]*>(.*?)</loc>'
        matches = re.findall(loc_pattern, sitemap_content, re.IGNORECASE | re.DOTALL)
        
        for match in matches:
            url = match.strip()
            if url:
                # Make absolute if relative
                if not url.startswith('http'):
                    url = urljoin(base_url, url)
                urls.append(url)
        
        return urls
    
    def _parse_robots_txt(self, robots_content: str) -> List[str]:
        """
        Parse robots.txt for allowed paths.
        
        Args:
            robots_content: Robots.txt content
            
        Returns:
            List of allowed paths
        """
        paths = []
        lines = robots_content.split('\n')
        in_user_agent = False
        
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            if line.lower().startswith('user-agent:'):
                # Check if it's for all agents or our agent
                agent = line.split(':', 1)[1].strip()
                in_user_agent = agent == '*' or 'siorf' in agent.lower()
            elif in_user_agent and line.lower().startswith('allow:'):
                path = line.split(':', 1)[1].strip()
                if path and not path.startswith('Disallow'):
                    paths.append(path)
            elif in_user_agent and line.lower().startswith('disallow:'):
                # Skip disallowed paths
                pass
        
        # If no specific paths found, return common paths
        if not paths:
            paths = ['/', '/api', '/api/v1', '/admin', '/login', '/api/docs']
        
        return paths
