import requests
import urllib3
import re
from bs4 import BeautifulSoup
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def sanitize_target(target):
    target = target.strip()
    if not target.startswith(('http://', 'https://')):
        target = 'https://' + target
    return target


def detect_cms(soup, headers):
    cms = []
    gen = headers.get('X-Generator', '')
    powered = headers.get('X-Powered-By', '')

    if 'WordPress' in gen or '/wp-content/' in str(soup):
        cms.append('WordPress')
    if 'Drupal' in gen or 'drupal' in str(soup).lower():
        cms.append('Drupal')
    if 'Joomla' in gen or 'joomla' in str(soup).lower():
        cms.append('Joomla')
    if 'Wix' in gen:
        cms.append('Wix Site')
    if 'Shopify' in powered or 'shopify' in str(soup).lower():
        cms.append('Shopify')
    if 'Magento' in powered or 'mage' in str(soup).lower()[:200]:
        cms.append('Magento')

    return cms


def detect_js_frameworks(soup):
    frameworks = []
    text = str(soup)
    if 'react' in text.lower() or 'reactroot' in text.lower() or '__NEXT_DATA__' in text:
        frameworks.append('React')
    if 'angular' in text.lower() or 'ng-app' in text or 'ng-version' in text:
        frameworks.append('Angular')
    if 'vue' in text.lower() or '__VUE__' in text:
        frameworks.append('Vue.js')
    if 'jquery' in text.lower():
        frameworks.append('jQuery')
    return frameworks


def detect_security_headers(headers):
    sec = []
    if headers.get('Strict-Transport-Security'):
        sec.append('HSTS')
    if headers.get('Content-Security-Policy'):
        sec.append('CSP')
    if headers.get('X-Content-Type-Options'):
        sec.append('X-Content-Type-Options')
    if headers.get('X-Frame-Options'):
        sec.append('X-Frame-Options')
    if headers.get('X-XSS-Protection'):
        sec.append('X-XSS-Protection')
    return sec


def detect_waf(headers, status_code):
    waf_headers = [
        'cf-ray', 'x-sucuri-id', 'x-sucuri-cache', 'x-powered-by-plesk',
        'x-waf', 'x-akamai', 'server-timing',
    ]
    wafs = []
    for h in waf_headers:
        if h in headers:
            wafs.append(h)
    if 'cloudflare' in str(headers).lower() or 'cf-ray' in headers:
        wafs.append('Cloudflare')
    if status_code == 403 and 'cdn' in str(headers).lower():
        wafs.append('Generic CDN/WAF')
    return wafs


def profile_target(target):
    result = {
        'title': None,
        'headers': {},
        'technologies': [],
        'domain': None,
        'cms': [],
        'js_frameworks': [],
        'security_headers': [],
        'waf': [],
        'status_code': None,
        'error': None,
    }
    try:
        target_url = sanitize_target(target)
        parsed = urlparse(target_url)
        result['domain'] = parsed.netloc or parsed.path

        resp = requests.get(
            target_url,
            timeout=10,
            headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'},
            verify=False,
            allow_redirects=True,
        )

        result['status_code'] = resp.status_code

        for key, value in resp.headers.items():
            result['headers'][key] = value

        soup = BeautifulSoup(resp.text, 'html.parser')
        if soup.title and soup.title.string:
            result['title'] = soup.title.string.strip()

        server = resp.headers.get('Server', '')
        if server:
            result['technologies'].append(f"Server: {server}")

        powered = resp.headers.get('X-Powered-By', '')
        if powered:
            result['technologies'].append(f"X-Powered-By: {powered}")

        result['cms'] = detect_cms(soup, resp.headers)
        result['js_frameworks'] = detect_js_frameworks(soup)
        result['security_headers'] = detect_security_headers(resp.headers)
        result['waf'] = detect_waf(resp.headers, resp.status_code)

        for c in result['cms']:
            result['technologies'].append(f"CMS: {c}")
        for f in result['js_frameworks']:
            result['technologies'].append(f"JS Framework: {f}")
        for s in result['security_headers']:
            result['technologies'].append(f"Security Header: {s}")
        if result['waf']:
            for w in result['waf']:
                result['technologies'].append(f"WAF: {w}")

    except Exception as e:
        result['error'] = str(e)

    return result
