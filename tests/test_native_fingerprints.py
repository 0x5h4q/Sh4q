import httpx

from sh4q.fingerprints import extract_http_metadata, fingerprint_response


response = httpx.Response(
    200,
    request=httpx.Request("GET", "https://example.com/"),
    headers=[
        ("server", "nginx/1.25.4"),
        ("x-powered-by", "PHP/8.2"),
        ("cf-ray", "abc-LHR"),
        ("cf-cache-status", "DYNAMIC"),
        ("set-cookie", "PHPSESSID=abc; Secure; HttpOnly"),
        ("content-type", "text/html; charset=utf-8"),
    ],
    content=b"<html><head><title> Demo Site </title><meta name='generator' content='WordPress 6.8'><link rel='stylesheet' href='/css/bootstrap-5.3.3.min.css'></head><body><script src='/wp-content/jquery-3.7.1.min.js'></script><div id='__NEXT_DATA__'></div></body></html>",
)
metadata = extract_http_metadata(response)
assert metadata["title"] == "Demo Site"
assert metadata["cookie_names"] == ["PHPSESSID"]
assert not metadata["sample_truncated"]
assert metadata["meta"]["generator"] == ["WordPress 6.8"]
assert metadata["scripts"] == ["/wp-content/jquery-3.7.1.min.js"]
assert metadata["stylesheets"] == ["/css/bootstrap-5.3.3.min.css"]

discoveries = fingerprint_response(str(response.url), response.status_code, response, metadata)
findings = {item.data["technologies"][0]: item.data for item in discoveries}
assert findings["nginx"]["version"] == "1.25.4"
assert findings["PHP"]["confidence"] == "high"
assert findings["Cloudflare"]["confidence"] == "high"
assert findings["Cloudflare"]["category"] == "cdn-waf"
assert findings["WordPress"]["category"] == "cms"
assert findings["WordPress"]["version"] == "6.8"
assert findings["Next.js"]["category"] == "web-framework"
assert findings["jQuery"]["version"] == "3.7.1"
assert findings["Bootstrap"]["version"] == "5.3.3"
assert all(item.data["signature_version"] == "2026.08.2" for item in discoveries)
assert all(item.data["detection_method"] == "offline-signature" for item in discoveries)
print("native fingerprint signature test passed")

# Regression: the NASA IT Security Warning Banner embeds
# https://www.nasa.gov/wp-content/themes/nasa/...svg on every host it is served
# from. A cross-origin reference is not evidence the page itself is WordPress,
# so it must not be reported as such. Same-host absolute and relative markers
# must still count.
def _tech(endpoint: str, html: bytes) -> dict:
    response = httpx.Response(
        200,
        request=httpx.Request("GET", endpoint),
        headers=[("server", "Apache"), ("content-type", "text/html")],
        content=html,
    )
    metadata = extract_http_metadata(response)
    return {
        item.data["technologies"][0]: item.data
        for item in fingerprint_response(str(response.url), response.status_code, response, metadata)
    }


external_banner = _tech(
    "https://goldsmr2.gesdisc.eosdis.nasa.gov/",
    b"<html><head><title>NASA IT Security Warning Banner</title></head><body>"
    b"<a href=\"https://www.nasa.gov\"><img src=\"https://www.nasa.gov/wp-content/themes/nasa/assets/images/nasa-logo.svg\"></a>"
    b"</body></html>",
)
assert "WordPress" not in external_banner, external_banner

same_host = _tech(
    "https://www.nasa.gov/",
    b"<html><head><title>wp</title></head><body>"
    b"<script src=\"https://www.nasa.gov/wp-content/themes/nasa/app.js\"></script>"
    b"</body></html>",
)
assert "WordPress" in same_host, same_host

relative = _tech(
    "https://other.example/",
    b"<html><head><title>rel</title></head><body>"
    b"<script src=\"/wp-content/themes/x/app.js\"></script>"
    b"</body></html>",
)
assert "WordPress" in relative, relative

print("native fingerprint external-asset regression test passed")
