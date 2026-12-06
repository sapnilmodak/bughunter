"""
Screenshot Capture - Screenshot capture for findings

Captures screenshots of vulnerable pages and annotates them.
Zero hardcoded capture - all algorithmic.
"""

import asyncio
import os
import base64
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger
from siorf.core.models import Finding


class ScreenshotCapture:
    """
    Screenshot capture for SIORF.
    
    Captures screenshots of vulnerable pages.
    Zero hardcoded capture - all algorithmic.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize screenshot capture.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Screenshot storage directory
        self.screenshot_dir = self.config.get("screenshot_dir", "screenshots")
        os.makedirs(self.screenshot_dir, exist_ok=True)
        
        # Try to import screenshot libraries (optional)
        self.playwright_available = False
        self.selenium_available = False
        
        try:
            from playwright.async_api import async_playwright
            self.playwright_available = True
            self.async_playwright = async_playwright
        except ImportError:
            pass
        
        try:
            from selenium import webdriver
            self.selenium_available = True
            self.webdriver = webdriver
        except ImportError:
            pass
    
    async def capture_screenshot(
        self,
        url: str,
        finding: Finding
    ) -> Optional[str]:
        """
        Capture screenshot of vulnerable page.
        
        Args:
            url: URL to capture
            finding: Finding instance
            
        Returns:
            Path to screenshot file or None
        """
        finding_id = finding.id if hasattr(finding, 'id') else str(id(finding))
        
        # Generate screenshot filename
        parsed = urlparse(url)
        domain = parsed.netloc.replace('.', '_')
        path = parsed.path.replace('/', '_')[:50]
        filename = f"{finding_id}_{domain}_{path}.png"
        filepath = os.path.join(self.screenshot_dir, filename)
        
        try:
            if self.playwright_available:
                return await self._capture_with_playwright(url, filepath)
            elif self.selenium_available:
                return await self._capture_with_selenium(url, filepath)
            else:
                # Fallback: use API or return None
                self.logger.warning("No screenshot library available, skipping screenshot")
                return None
        
        except Exception as e:
            self.logger.error(f"Screenshot capture failed: {e}")
            return None
    
    async def _capture_with_playwright(
        self,
        url: str,
        filepath: str
    ) -> str:
        """
        Capture screenshot using Playwright.
        
        Args:
            url: URL to capture
            filepath: Output file path
            
        Returns:
            File path
        """
        async with self.async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.goto(url, wait_until="networkidle")
            await page.screenshot(path=filepath, full_page=True)
            await browser.close()
        
        return filepath
    
    async def _capture_with_selenium(
        self,
        url: str,
        filepath: str
    ) -> str:
        """
        Capture screenshot using Selenium.

        Selenium's webdriver API is synchronous, so the actual capture runs
        in a worker thread via asyncio.to_thread to keep this coroutine
        non-blocking.

        Args:
            url: URL to capture
            filepath: Output file path

        Returns:
            File path
        """
        await asyncio.to_thread(self._capture_with_selenium_sync, url, filepath)
        return filepath

    def _capture_with_selenium_sync(self, url: str, filepath: str) -> None:
        options = self.webdriver.ChromeOptions()
        options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-gpu")
        options.add_argument("--disable-dev-shm-usage")

        driver = self.webdriver.Chrome(options=options)
        try:
            driver.set_page_load_timeout(self.config.get("timeout", 30))
            driver.get(url)
            driver.save_screenshot(filepath)
        finally:
            driver.quit()
    
    def annotate_screenshot(
        self,
        image_path: str,
        annotations: List[Dict[str, Any]]
    ) -> str:
        """
        Annotate screenshot with highlights.
        
        Args:
            image_path: Path to screenshot image
            annotations: List of annotation dictionaries
            
        Returns:
            Path to annotated image
        """
        # Try to use PIL for annotation
        try:
            from PIL import Image, ImageDraw, ImageFont
            
            img = Image.open(image_path)
            draw = ImageDraw.Draw(img)
            
            for annotation in annotations:
                x = annotation.get("x", 0)
                y = annotation.get("y", 0)
                width = annotation.get("width", 100)
                height = annotation.get("height", 100)
                color = annotation.get("color", "red")
                
                # Draw rectangle
                draw.rectangle([x, y, x + width, y + height], outline=color, width=3)
            
            # Save annotated image
            annotated_path = image_path.replace('.png', '_annotated.png')
            img.save(annotated_path)
            
            return annotated_path
        
        except ImportError:
            self.logger.warning("PIL not available, skipping annotation")
            return image_path
    
    def store_screenshot(
        self,
        finding_id: str,
        image_path: str
    ) -> str:
        """
        Store screenshot for finding.
        
        Args:
            finding_id: Finding ID
            image_path: Path to screenshot
            
        Returns:
            Stored file path
        """
        # Move or copy screenshot to organized location
        stored_path = os.path.join(self.screenshot_dir, f"{finding_id}.png")
        
        try:
            import shutil
            shutil.copy2(image_path, stored_path)
            return stored_path
        except Exception as e:
            self.logger.error(f"Failed to store screenshot: {e}")
            return image_path
    
    def get_screenshot(self, finding_id: str) -> Optional[str]:
        """
        Get screenshot path for finding.
        
        Args:
            finding_id: Finding ID
            
        Returns:
            Screenshot file path or None
        """
        screenshot_path = os.path.join(self.screenshot_dir, f"{finding_id}.png")
        
        if os.path.exists(screenshot_path):
            return screenshot_path
        
        return None

