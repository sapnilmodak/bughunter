from siorf.discovery.browser_crawler import BrowserCrawler
from siorf.discovery.html_crawler import CrawledPage


def test_browser_crawler_coverage_tracks_forms_api_calls_and_blocked_actions():
    crawler = BrowserCrawler(config={"browser_crawl": {"max_depth": 1}})
    crawler.coverage_report = crawler._new_coverage_report("https://app.example.test")
    crawler.coverage_report["authenticated"] = True

    crawler._record_action_inventory(
        "https://app.example.test/dashboard",
        [
            {
                "action": "https://app.example.test/search",
                "method": "GET",
                "inputs": [
                    {"name": "q", "type": "text"},
                    {"name": "csrf_token", "type": "hidden"},
                ],
            }
        ],
    )
    crawler._record_csrf_fields(
        "https://app.example.test/dashboard",
        [
            {
                "action": "https://app.example.test/search",
                "method": "GET",
                "inputs": [{"name": "csrf_token", "type": "hidden"}],
            }
        ],
    )
    crawler._record_browser_api_calls([
        {"url": "https://app.example.test/api/profile", "method": "GET", "resource_type": "fetch"},
        {"url": "https://app.example.test/api/profile", "method": "GET", "resource_type": "fetch"},
    ])
    crawler._record_crawl_graph("https://app.example.test/dashboard", ["https://app.example.test/search"])
    crawler._record_auth_loss("https://app.example.test/account", 401)
    crawler.crawled_pages = [
        CrawledPage(
            url="https://app.example.test/dashboard",
            depth=0,
            status_code=200,
            links=["https://app.example.test/search"],
            forms=[],
            scripts=[],
            title="Dashboard",
        )
    ]
    crawler.visited_urls = {"https://app.example.test/dashboard"}
    crawler._finalize_coverage_report()

    assert crawler.coverage_report["pages_crawled"] == 1
    assert crawler.coverage_report["links_discovered"] == 1
    assert crawler.coverage_report["browser_api_call_count"] == 1
    assert crawler.coverage_report["form_actions"][0]["inputs"] == ["q", "csrf_token"]
    assert crawler.coverage_report["csrf_token_field_count"] == 1
    assert crawler.coverage_report["crawl_graph"]["edges"][0] == {
        "from": "https://app.example.test/dashboard",
        "to": "https://app.example.test/search",
    }
    assert crawler.coverage_report["auth_loss_detected"] is True
    assert crawler.coverage_report["session_expiry_detected"] is True
    assert crawler.coverage_report["auth_loss_urls"] == ["https://app.example.test/account"]


def test_browser_crawler_no_playwright_fallback_exposes_coverage(monkeypatch):
    crawler = BrowserCrawler(config={})
    crawler.available = False

    pages = __import__("asyncio").run(crawler.crawl("https://app.example.test"))

    assert len(pages) == 1
    assert crawler.coverage_report["playwright_available"] is False
    assert crawler.coverage_report["pages_crawled"] == 1
